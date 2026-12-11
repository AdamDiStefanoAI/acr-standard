"""Reconciliation state machine tests (spec v1.3.0 §20 item 6, PR-B).

A dispatched effect whose outcome is unknown enters
waiting-for-reconciliation under a named owner with a stated deadline,
reservation held against projected spend, owner notified exactly once.
The deadline converts waiting to terminal failed_unknown with the
reservation still held; only a reconciler's confirmed provider check
rewrites dispatched_unknown and releases the hold. Probes 12.1/12.3/12.5
are served here; the terminal account and fixture surface are PR-C, and
nothing here claims v1.3.0 conformance yet.
"""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import AsyncMock

import pytest
from fakeredis.aioredis import FakeRedis
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from acr.common.errors import OperationConflictError, OperationValidationError
from acr.common.operator_auth import get_operator_principal
from acr.common.time import utcnow
from acr.config import settings
from acr.db.models import (
    ApprovalRequestRecord,
    DispatchedEffectRecord,
    IntegrationOutboxRecord,
)
from acr.gateway import spend_control
from acr.gateway.router import argument_digest
from acr.main import app
from acr.pillar1_identity.registry import get_manifest
from acr.pillar2_policy.models import PolicyEvaluationResult
from acr.pillar6_authority import approval as ap
from acr.pillar6_authority import receipts, resumption
from acr.pillar6_authority import reconciliation as rec


@pytest.fixture
def slack_on(monkeypatch):
    monkeypatch.setattr(settings, "slack_enabled", True)
    monkeypatch.setattr(settings, "slack_alerts_channel", "C-RECON")
    monkeypatch.setattr(settings, "slack_approvals_channel", "")


async def _seed(
    db: AsyncSession,
    operation_id: str = "op-recon-1",
    *,
    agent_id: str = "recon-agent",
    state: str = "dispatched",
    amount: float = 0.25,
    deadline=None,
) -> DispatchedEffectRecord:
    record = DispatchedEffectRecord(
        operation_id=operation_id,
        correlation_id="corr-recon",
        agent_id=agent_id,
        tool_name="issue_refund",
        argument_digest=argument_digest({"customer_id": "C-12000", "amount": 10}),
        decision="allow",
        state=state,
        outcome="dispatched_unknown" if state != "dispatched" else None,
        reconciliation_owner="platform-admin",
        reconciliation_deadline=deadline,
        reservation_held=state != "dispatched",
        reservation_amount_usd=amount,
    )
    db.add(record)
    await db.commit()
    return record


async def _notifications(db: AsyncSession) -> list[IntegrationOutboxRecord]:
    result = await db.execute(
        select(IntegrationOutboxRecord).where(
            IntegrationOutboxRecord.event_type == "reconciliation.owner_notified"
        )
    )
    return list(result.scalars().all())


# ── Entering waiting ──────────────────────────────────────────────────────


async def test_report_unknown_waits_holds_and_notifies_once(db: AsyncSession, slack_on):
    await _seed(db)
    record = await rec.report_unknown(db, "op-recon-1")
    await db.commit()

    assert record.state == "waiting_for_reconciliation"
    assert record.outcome == "dispatched_unknown"
    assert record.reservation_held is True
    assert record.reconciliation_owner == "platform-admin"
    assert record.reconciliation_deadline is not None
    assert record.owner_notified_at is not None
    assert record.last_confirmed_state == "dispatched"

    rows = await _notifications(db)
    assert len(rows) == 1
    assert rows[0].integration == "slack"
    assert rows[0].reference == "op-recon-1"
    assert rows[0].payload["operation_id"] == "op-recon-1"
    assert rows[0].payload["correlation_id"] == "corr-recon"
    assert rows[0].payload["reconciliation_owner"] == "platform-admin"
    assert rows[0].payload["last_confirmed_state"] == "dispatched"
    assert rows[0].payload["reconciliation_deadline"]


async def test_double_loss_signal_is_idempotent(db: AsyncSession, slack_on):
    await _seed(db)
    first = await rec.report_unknown(db, "op-recon-1")
    await db.commit()
    deadline = first.reconciliation_deadline

    second = await rec.report_unknown(db, "op-recon-1")
    await db.commit()
    assert second.state == "waiting_for_reconciliation"
    assert second.reconciliation_deadline == deadline
    assert len(await _notifications(db)) == 1


async def test_report_unknown_on_terminal_conflicts(db: AsyncSession, slack_on):
    await _seed(db, state="terminal")
    with pytest.raises(OperationConflictError):
        await rec.report_unknown(db, "op-recon-1")


async def test_zero_cost_reservation_still_held(db: AsyncSession, slack_on):
    await _seed(db, amount=0.0)
    record = await rec.report_unknown(db, "op-recon-1")
    await db.commit()
    assert record.reservation_held is True
    assert record.reservation_amount_usd == 0.0


# ── Reservation against projected spend ───────────────────────────────────


async def test_projected_spend_includes_held_reservation(db: AsyncSession, slack_on, monkeypatch):
    monkeypatch.setattr(settings, "allow_degraded_dependencies", True)
    await _seed(db)
    # No Redis in tests; degraded mode opted in explicitly. The held sum
    # must still ride on top of the estimate.
    await rec.report_unknown(db, "op-recon-1")
    await db.commit()
    projected = await spend_control.get_authoritative_projected_spend("recon-agent", 0.10, db=db)
    assert projected == pytest.approx(0.35)


async def test_reservation_survives_hour_bucket_rollover(db: AsyncSession, slack_on, monkeypatch):
    await _seed(db)
    await rec.report_unknown(db, "op-recon-1")
    await db.commit()

    redis = FakeRedis(decode_responses=True)
    monkeypatch.setattr(spend_control, "get_redis_or_none", lambda: redis)
    # Simulate rollover: the new hour bucket is empty, the old bucket's
    # spend is gone. The database-held reservation must not evaporate.
    projected = await spend_control.get_authoritative_projected_spend("recon-agent", 0.10, db=db)
    assert projected == pytest.approx(0.35)
    await redis.aclose()


# ── Deadline sweeper ──────────────────────────────────────────────────────


async def test_sweeper_converts_overdue_to_terminal_still_held(db: AsyncSession, slack_on):
    await _seed(db)
    record = await rec.report_unknown(db, "op-recon-1")
    await db.commit()

    past = utcnow() + timedelta(minutes=31)
    count = await rec.expire_waiting_reconciliations(db, now=past)
    await db.commit()
    assert count == 1

    await db.refresh(record)
    assert record.state == "terminal"
    assert record.terminal_outcome == "failed_unknown"
    assert record.outcome == "dispatched_unknown"
    assert record.reservation_held is True

    # Sweeper is idempotent.
    assert await rec.expire_waiting_reconciliations(db, now=past) == 0


async def test_sweeper_leaves_unexpired_waiting_alone(db: AsyncSession, slack_on):
    await _seed(db)
    await rec.report_unknown(db, "op-recon-1")
    await db.commit()
    assert await rec.expire_waiting_reconciliations(db, now=utcnow()) == 0


# ── Reconciler confirm ────────────────────────────────────────────────────


async def test_confirm_from_waiting_releases_reservation(db: AsyncSession, slack_on, monkeypatch):
    monkeypatch.setattr(settings, "allow_degraded_dependencies", True)
    await _seed(db)
    await rec.report_unknown(db, "op-recon-1")
    await db.commit()

    record = await rec.confirm_operation(
        db,
        "op-recon-1",
        outcome="completed",
        evidence={"provider": "payments", "provider_ref": "pay_123", "settled": True},
        reconciled_by="operator-alice",
    )
    await db.commit()
    assert record.state == "terminal"
    assert record.outcome == "completed"
    assert record.terminal_outcome == "completed"
    assert record.reservation_held is False
    assert record.reconciled_by == "operator-alice"
    assert record.reconciled_at is not None
    assert record.reconciliation_evidence["provider_ref"] == "pay_123"

    projected = await spend_control.get_authoritative_projected_spend("recon-agent", 0.10, db=db)
    assert projected == pytest.approx(0.10)


async def test_confirm_after_deadline_still_releases(db: AsyncSession, slack_on):
    await _seed(db)
    await rec.report_unknown(db, "op-recon-1")
    await db.commit()
    await rec.expire_waiting_reconciliations(db, now=utcnow() + timedelta(minutes=31))
    await db.commit()
    # The deadline bounded the waiting; it confirmed nothing. A late
    # provider check still records the outcome and releases the hold,
    # otherwise the reservation would be permanent.
    record = await rec.confirm_operation(
        db,
        "op-recon-1",
        outcome="completed",
        evidence={"provider_ref": "pay_late"},
        reconciled_by="operator-alice",
    )
    await db.commit()
    assert record.state == "terminal"
    assert record.outcome == "completed"
    assert record.terminal_outcome == "completed"
    assert record.reservation_held is False
    # And a confirmed outcome stands: no second confirm.
    with pytest.raises(OperationConflictError):
        await rec.confirm_operation(
            db,
            "op-recon-1",
            outcome="cancelled_before_dispatch",
            evidence={"provider_ref": "pay_late"},
            reconciled_by="operator-alice",
        )


async def test_confirm_requires_evidence_and_valid_outcome(db: AsyncSession):
    await _seed(db)
    with pytest.raises(OperationValidationError):
        await rec.confirm_operation(
            db, "op-recon-1", outcome="completed", evidence={}, reconciled_by="op"
        )
    with pytest.raises(OperationValidationError):
        await rec.confirm_operation(
            db,
            "op-recon-1",
            outcome="dispatched_unknown",
            evidence={"provider_ref": "x"},
            reconciled_by="op",
        )


async def test_confirm_from_dispatched(db: AsyncSession):
    await _seed(db)
    record = await rec.confirm_operation(
        db,
        "op-recon-1",
        outcome="cancelled_before_dispatch",
        evidence={"provider": "payments", "found": False},
        reconciled_by="operator-bob",
    )
    await db.commit()
    assert record.state == "terminal"
    assert record.outcome == "cancelled_before_dispatch"
    assert record.reservation_held is False


# ── Approval-path entry signal ────────────────────────────────────────────


async def test_approval_unknown_receipt_creates_waiting_row(db: AsyncSession, slack_on):
    approval = ApprovalRequestRecord(
        request_id="apr-recon-1",
        correlation_id="corr-apr",
        agent_id="recon-agent",
        tool_name="issue_refund",
        parameters={"amount": 250},
        status="approved",
        decision="approved",
        decided_by="operator-alice",
    )
    db.add(approval)
    await db.commit()

    record = await rec.ensure_approval_unknown(db, approval, reservation_amount_usd=0.25)
    await db.commit()
    assert record.approval_request_id == "apr-recon-1"
    assert record.state == "waiting_for_reconciliation"
    assert record.outcome == "dispatched_unknown"
    assert record.reservation_held is True
    assert record.reservation_amount_usd == 0.25
    assert record.argument_digest == argument_digest({"amount": 250})
    assert len(await _notifications(db)) == 1

    # Idempotent: same row, no second notification.
    again = await rec.ensure_approval_unknown(db, approval)
    await db.commit()
    assert again.operation_id == record.operation_id
    assert len(await _notifications(db)) == 1


async def test_execute_approval_unknown_enters_reconciliation(
    db: AsyncSession, sample_agent, monkeypatch, slack_on
):
    redis = FakeRedis(decode_responses=True)
    monkeypatch.setattr(resumption, "get_redis_or_none", lambda: redis)
    monkeypatch.setattr(resumption, "is_agent_killed", AsyncMock(return_value=False))
    policy_identity = {"core": "core", "operator": "operator", "studio": "studio"}
    monkeypatch.setattr(
        resumption, "expected_policy_identity", AsyncMock(return_value=policy_identity)
    )
    monkeypatch.setattr(
        resumption,
        "evaluate_policy",
        AsyncMock(
            return_value=PolicyEvaluationResult(
                final_decision="escalate",
                decisions=[],
                approval_queue="finance",
                policy_identity=policy_identity,
            )
        ),
    )
    monkeypatch.setattr(
        resumption, "get_authoritative_projected_spend", AsyncMock(return_value=0.25)
    )
    monkeypatch.setattr(ap, "adjust_authoritative_spend", AsyncMock())
    executor = AsyncMock(side_effect=TimeoutError("response lost after commit"))
    monkeypatch.setattr(ap, "execute_action", executor)
    manifest = await get_manifest(db, sample_agent.agent_id)
    record = await ap.create_approval_request(
        db,
        correlation_id="recon-exec",
        agent_id=sample_agent.agent_id,
        tool_name="issue_refund",
        parameters={"amount": 250},
        description="Fixture refund",
        approval_queue="finance",
        sla_minutes=60,
        authorization_snapshot=resumption.authorization_snapshot(
            manifest, policy_identity, {"isolate": None, "restrict": None, "throttle": None}
        ),
        request_context={"tenant": "fixture"},
    )
    await db.commit()
    await ap.approve(db, record.request_id, "fixture-operator", "Fixture approval")
    await db.commit()

    with pytest.raises(TimeoutError):
        await ap.execute_approval(db, record)
    await db.rollback()

    receipt = await receipts.get_execution_receipt(db, record.request_id)
    assert receipt.state == "unknown"
    result = await db.execute(
        select(DispatchedEffectRecord).where(
            DispatchedEffectRecord.approval_request_id == record.request_id
        )
    )
    effect = result.scalar_one()
    assert effect.state == "waiting_for_reconciliation"
    assert effect.outcome == "dispatched_unknown"
    assert effect.reservation_held is True
    assert len(await _notifications(db)) == 1
    await redis.aclose()


# ── API surface ───────────────────────────────────────────────────────────


async def test_operations_api_round_trip(async_client: AsyncClient, db: AsyncSession, slack_on):
    await _seed(db)

    response = await async_client.get("/acr/operations/op-recon-1")
    assert response.status_code == 200
    assert response.json()["state"] == "dispatched"

    response = await async_client.post(
        "/acr/operations/op-recon-1/report-unknown",
        json={"last_confirmed_state": "worker_lost"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["state"] == "waiting_for_reconciliation"
    assert body["outcome"] == "dispatched_unknown"
    assert body["reservation_held"] is True
    assert body["last_confirmed_state"] == "worker_lost"
    assert body["owner_notified_at"] is not None

    response = await async_client.post(
        "/acr/operations/op-recon-1/confirm",
        json={"outcome": "completed", "evidence": {"provider_ref": "pay_9"}},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["state"] == "terminal"
    assert body["outcome"] == "completed"
    assert body["reservation_held"] is False
    assert body["reconciled_by"] == "test-operator"


async def test_confirm_without_evidence_rejected_by_api(
    async_client: AsyncClient, db: AsyncSession
):
    await _seed(db)
    response = await async_client.post(
        "/acr/operations/op-recon-1/confirm",
        json={"outcome": "completed", "evidence": {}},
    )
    assert response.status_code == 422


async def test_operations_api_rejects_agent_token(async_client: AsyncClient, db: AsyncSession):
    await _seed(db)
    # Remove the operator override: a bare agent bearer token is not an
    # operator credential and must not reach reconciliation routes.
    app.dependency_overrides.pop(get_operator_principal, None)
    response = await async_client.post(
        "/acr/operations/op-recon-1/confirm",
        json={"outcome": "completed", "evidence": {"provider_ref": "pay_9"}},
        headers={"Authorization": "Bearer agent-token-not-operator"},
    )
    assert response.status_code in (401, 403)
    response = await async_client.get(
        "/acr/operations/op-recon-1",
        headers={"Authorization": "Bearer agent-token-not-operator"},
    )
    assert response.status_code in (401, 403)


async def test_unknown_operation_404(async_client: AsyncClient):
    response = await async_client.get("/acr/operations/op-nope")
    assert response.status_code == 404
