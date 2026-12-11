"""Reconciliation state machine for dispatched effects (spec v1.3.0 §20 item 6).

A dispatched effect whose outcome cannot be confirmed is not retried and
not forgotten: it enters ``waiting_for_reconciliation`` under a named
owner with a stated deadline, its reservation held against projected
spend, and the owner notified exactly once. At the deadline, answered or
not, the run converts to a stated terminal state (``failed_unknown``)
with the reservation STILL held — an unanswered owner must not leave a
run waiting with budget reserved indefinitely, and the hold is released
only by a reconciler's confirmed provider check (telemetry rule 10:
``dispatched_unknown`` is never rewritten without one).

Every transition is a compare-and-swap on the current state inside the
caller's transaction, so concurrent loss signals, confirmations, and
sweeper runs are idempotent. Functions here flush but never commit; the
caller owns the transaction (the API dependency, the lifespan sweeper
loop, or the approval execution path), matching
``expire_timed_out_approvals``.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta

import structlog
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from acr.common.errors import (
    OperationConflictError,
    OperationNotFoundError,
    OperationValidationError,
)
from acr.common.time import utcnow
from acr.config import settings
from acr.db.models import ApprovalRequestRecord, DispatchedEffectRecord

logger = structlog.get_logger(__name__)

CONFIRMABLE_OUTCOMES = ("completed", "cancelled_before_dispatch")


def _argument_digest(parameters: dict) -> str:
    """SHA-256 of canonical JSON; mirrors gateway.router.argument_digest.

    Duplicated rather than imported: the gateway router imports the
    approval path, and this module must not grow an import cycle with it.
    """
    canonical = json.dumps(
        parameters, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _stated_deadline(record: DispatchedEffectRecord, now: datetime) -> datetime:
    """The deadline already stated at pre-dispatch, or now + configured."""
    if record.reconciliation_deadline is not None:
        return record.reconciliation_deadline
    minutes = max(1, settings.reconciliation_deadline_minutes)
    return now + timedelta(minutes=minutes)


async def get_operation(db: AsyncSession, operation_id: str) -> DispatchedEffectRecord:
    result = await db.execute(
        select(DispatchedEffectRecord).where(DispatchedEffectRecord.operation_id == operation_id)
    )
    record = result.scalar_one_or_none()
    if record is None:
        raise OperationNotFoundError(f"Operation '{operation_id}' not found")
    return record


async def _notify_owner_once(db: AsyncSession, record: DispatchedEffectRecord) -> None:
    """Stamp + enqueue the owner notification, exactly once, same transaction.

    The stamp is a CAS on ``owner_notified_at IS NULL``: whichever
    transaction wins it enqueues the outbox event; every later loss
    signal sees the stamp and enqueues nothing. The outbox producers are
    gated per integration (all-off writes no rows, the WS4 invariant);
    the stamp records that notification was dispatched to the producers.
    """
    now = utcnow()
    stamped = await db.execute(
        update(DispatchedEffectRecord)
        .where(
            DispatchedEffectRecord.operation_id == record.operation_id,
            DispatchedEffectRecord.owner_notified_at.is_(None),
        )
        .values(owner_notified_at=now)
        .execution_options(synchronize_session=False)
    )
    if stamped.rowcount != 1:
        return
    record.owner_notified_at = now
    from acr.integrations.events import notify_reconciliation_owner

    await notify_reconciliation_owner(db, record)
    logger.info(
        "reconciliation_owner_notified",
        operation_id=record.operation_id,
        owner=record.reconciliation_owner,
        deadline=record.reconciliation_deadline.isoformat()
        if record.reconciliation_deadline
        else None,
    )


async def report_unknown(
    db: AsyncSession,
    operation_id: str,
    *,
    last_confirmed_state: str | None = None,
) -> DispatchedEffectRecord:
    """Enter waiting-for-reconciliation from dispatched. Idempotent.

    A repeat loss signal against an already-waiting operation returns it
    unchanged (deadline unmoved, no second notification). A terminal
    operation cannot re-enter waiting: its outcome stands.
    """
    record = await get_operation(db, operation_id)
    if record.state == "waiting_for_reconciliation":
        return record
    if record.state == "terminal":
        raise OperationConflictError(
            f"Operation {operation_id} is already terminal "
            f"({record.terminal_outcome or record.outcome}); outcome stands"
        )
    now = utcnow()
    deadline = _stated_deadline(record, now)
    confirmed = last_confirmed_state or record.last_confirmed_state or "dispatched"
    changed = await db.execute(
        update(DispatchedEffectRecord)
        .where(
            DispatchedEffectRecord.operation_id == operation_id,
            DispatchedEffectRecord.state == "dispatched",
        )
        .values(
            state="waiting_for_reconciliation",
            outcome="dispatched_unknown",
            reservation_held=True,
            reconciliation_deadline=deadline,
            last_confirmed_state=confirmed,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        # Lost the race: re-read and apply the idempotency rules to the
        # state that actually won.
        await db.rollback()
        return await report_unknown(db, operation_id, last_confirmed_state=last_confirmed_state)
    record.state = "waiting_for_reconciliation"
    record.outcome = "dispatched_unknown"
    record.reservation_held = True
    record.reconciliation_deadline = deadline
    record.last_confirmed_state = confirmed
    await _notify_owner_once(db, record)
    await db.flush()
    logger.info(
        "reconciliation_waiting",
        operation_id=operation_id,
        agent_id=record.agent_id,
        owner=record.reconciliation_owner,
        deadline=deadline.isoformat(),
        reservation_amount_usd=record.reservation_amount_usd,
    )
    return record


def _release_reservation(record: DispatchedEffectRecord) -> None:
    """The single reservation-release site in the codebase.

    Release is flipping the held flag on the database row inside the
    reconciler's transaction. Projected spend sums held rows from the
    database, so there is no Redis decrement to drift and no second
    release path to multiply.
    """
    record.reservation_held = False


async def confirm_operation(
    db: AsyncSession,
    operation_id: str,
    *,
    outcome: str,
    evidence: dict,
    reconciled_by: str,
) -> DispatchedEffectRecord:
    """Confirm an outcome with provider-check evidence; release the hold.

    Valid from ``dispatched`` or ``waiting_for_reconciliation``, and from
    terminal ``failed_unknown``: the deadline bounds the waiting, it does
    not confirm anything, so a reconciler who later completes the
    provider check must still be able to record the outcome and release
    the reservation — otherwise the hold would be permanent. This is the
    only path that rewrites ``dispatched_unknown`` (telemetry rule 10),
    and it requires non-empty evidence and an operator identity. A
    confirmed outcome is written once and stands.
    """
    if outcome not in CONFIRMABLE_OUTCOMES:
        raise OperationValidationError(
            f"outcome must be one of {CONFIRMABLE_OUTCOMES}, got '{outcome}'"
        )
    if not isinstance(evidence, dict) or not evidence:
        raise OperationValidationError("confirm requires non-empty provider-check evidence")
    record = await get_operation(db, operation_id)
    if record.state == "terminal" and record.terminal_outcome != "failed_unknown":
        raise OperationConflictError(
            f"Operation {operation_id} is already terminal "
            f"({record.terminal_outcome or record.outcome}); outcome stands"
        )
    now = utcnow()
    changed = await db.execute(
        update(DispatchedEffectRecord)
        .where(
            DispatchedEffectRecord.operation_id == operation_id,
            DispatchedEffectRecord.state.in_(("dispatched", "waiting_for_reconciliation"))
            | (
                (DispatchedEffectRecord.state == "terminal")
                & (DispatchedEffectRecord.terminal_outcome == "failed_unknown")
                & (DispatchedEffectRecord.outcome == "dispatched_unknown")
            ),
        )
        .values(
            state="terminal",
            outcome=outcome,
            terminal_outcome=outcome,
            reconciled_by=reconciled_by,
            reconciled_at=now,
            reconciliation_evidence=evidence,
            last_confirmed_state=outcome,
            updated_at=now,
        )
        .execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        await db.rollback()
        raise OperationConflictError(
            f"Operation {operation_id} changed state concurrently; re-read and retry"
        )
    record.state = "terminal"
    record.outcome = outcome
    record.terminal_outcome = outcome
    _release_reservation(record)
    record.reconciled_by = reconciled_by
    record.reconciled_at = now
    record.reconciliation_evidence = evidence
    record.last_confirmed_state = outcome
    await db.flush()
    logger.info(
        "reconciliation_confirmed",
        operation_id=operation_id,
        outcome=outcome,
        reconciled_by=reconciled_by,
    )
    return record


async def expire_waiting_reconciliations(db: AsyncSession, *, now: datetime | None = None) -> int:
    """Convert overdue waiting operations to terminal failed_unknown.

    The reservation remains held and the outcome remains
    ``dispatched_unknown``: the deadline bounds the waiting, it does not
    confirm anything. Only the reconciler releases the hold. Returns
    the count converted. Caller commits.
    """
    now = now or utcnow()
    result = await db.execute(
        select(DispatchedEffectRecord.operation_id).where(
            DispatchedEffectRecord.state == "waiting_for_reconciliation",
            DispatchedEffectRecord.reconciliation_deadline.is_not(None),
            DispatchedEffectRecord.reconciliation_deadline <= now,
        )
    )
    operation_ids = list(result.scalars().all())
    count = 0
    for operation_id in operation_ids:
        changed = await db.execute(
            update(DispatchedEffectRecord)
            .where(
                DispatchedEffectRecord.operation_id == operation_id,
                DispatchedEffectRecord.state == "waiting_for_reconciliation",
                DispatchedEffectRecord.reconciliation_deadline <= now,
            )
            .values(
                state="terminal",
                terminal_outcome="failed_unknown",
                updated_at=now,
            )
            .execution_options(synchronize_session=False)
        )
        if changed.rowcount == 1:
            count += 1
            logger.warning(
                "reconciliation_deadline_expired",
                operation_id=operation_id,
                terminal_outcome="failed_unknown",
                reservation_still_held=True,
            )
    if count:
        await db.flush()
    return count


async def ensure_approval_unknown(
    db: AsyncSession,
    approval: ApprovalRequestRecord,
    *,
    reservation_amount_usd: float = 0.0,
) -> DispatchedEffectRecord:
    """Approval-path loss signal: receipt landed ``unknown``.

    Creates the dispatched-effect row linked by ``approval_request_id``
    if the approval path never created one (PR-A deferred this), or
    links the existing row, then enters waiting-for-reconciliation.
    Idempotent: a repeat call returns the waiting (or terminal) row
    without a second notification.
    """
    result = await db.execute(
        select(DispatchedEffectRecord).where(
            DispatchedEffectRecord.approval_request_id == approval.request_id
        )
    )
    record = result.scalar_one_or_none()
    if record is None:
        now = utcnow()
        record = DispatchedEffectRecord(
            operation_id=f"op-{uuid.uuid4()}",
            correlation_id=approval.correlation_id,
            agent_id=approval.agent_id,
            tool_name=approval.tool_name,
            argument_digest=_argument_digest(approval.parameters or {}),
            # The human approval is the authorizing decision; the effect
            # was authorized to execute exactly as approved.
            decision="allow",
            state="dispatched",
            outcome=None,
            approval_request_id=approval.request_id,
            reconciliation_owner=settings.reconciliation_owner_default,
            reconciliation_deadline=now
            + timedelta(minutes=max(1, settings.reconciliation_deadline_minutes)),
            reservation_held=False,
            reservation_amount_usd=reservation_amount_usd,
            last_confirmed_state="approval_dispatch_unknown",
        )
        db.add(record)
        try:
            await db.flush()
        except IntegrityError:
            # Concurrent creator won; link to its row instead.
            await db.rollback()
            result = await db.execute(
                select(DispatchedEffectRecord).where(
                    DispatchedEffectRecord.approval_request_id == approval.request_id
                )
            )
            record = result.scalar_one()
    if record.state == "terminal":
        return record
    return await report_unknown(
        db,
        record.operation_id,
        last_confirmed_state=record.last_confirmed_state or "approval_dispatch_unknown",
    )
