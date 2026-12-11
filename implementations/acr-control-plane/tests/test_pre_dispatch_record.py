"""Pre-dispatch record + dispatch gate tests (spec v1.3.0 P2 item 8, PR-A).

An enforced allow/modify is an authorized dispatch: its durable
pre-dispatch record (server-minted operation_id, tool, argument digest,
authorizing decision, correlation ID) is created inside the §18
decision-recording transaction, before the evaluate response returns.
An evaluate presenting an operation_id is a redispatch attempt and is
denied and logged at the dispatch gate from the recorded state. Observe
mode creates no dispatch record. The reconciliation state machine is
PR-B; nothing here claims v1.3.0 conformance yet.
"""

from __future__ import annotations

import hashlib
import json
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from acr.db.models import DispatchedEffectRecord, PolicyDecisionRecord
from acr.gateway import router as gateway_router
from acr.gateway.models import EvaluateRequest, EvaluateResponse
from acr.gateway.router import _record_policy_decisions, argument_digest
from acr.pillar1_identity.models import AgentBoundaries, AgentRegisterRequest
from acr.pillar1_identity.registry import register_agent
from acr.pillar2_policy.models import PolicyDecision, PolicyEvaluationResult

DENY_RESULT = PolicyEvaluationResult(
    final_decision="deny",
    decisions=[PolicyDecision(policy_id="acr-deny-0", decision="deny", reason="blocked")],
    reason="blocked",
    latency_ms=3,
)
ESCALATE_RESULT = PolicyEvaluationResult(
    final_decision="escalate",
    decisions=[
        PolicyDecision(policy_id="acr-escalate", decision="escalate", reason="Needs approval")
    ],
    reason="Needs approval",
    latency_ms=4,
)
MODIFY_RESULT = PolicyEvaluationResult(
    final_decision="modify",
    decisions=[PolicyDecision(policy_id="acr-modify", decision="modify", reason="capped")],
    reason="capped",
    latency_ms=3,
    modified_parameters={"customer_id": "C-12000", "amount": 25},
)


def _body(agent_id: str, parameters: dict | None = None, **extra) -> dict:
    body = {
        "agent_id": agent_id,
        "action": {
            "tool_name": "issue_refund",
            "parameters": parameters or {"customer_id": "C-12000", "amount": 10},
        },
        "context": {"session_id": "sess-predispatch"},
    }
    body.update(extra)
    return body


async def _register(
    db: AsyncSession, agent_id: str, mode: str = "enforce", risk_tier: str = "medium"
):
    record = await register_agent(
        db,
        AgentRegisterRequest(
            agent_id=agent_id,
            owner="predispatch-tests@example.com",
            purpose="Pre-dispatch test agent",
            risk_tier=risk_tier,  # type: ignore[arg-type]
            allowed_tools=["issue_refund", "query_customer_db"],
            boundaries=AgentBoundaries(
                default_action_cost_usd=0.05,
                tool_costs_usd={"issue_refund": 0.25},
            ),
            enforcement_mode=mode,  # type: ignore[arg-type]
        ),
    )
    await db.commit()
    return record


async def _effects(test_engine, agent_id: str) -> list[DispatchedEffectRecord]:
    factory = async_sessionmaker(bind=test_engine, expire_on_commit=False)
    async with factory() as session:
        result = await session.execute(
            select(DispatchedEffectRecord).where(DispatchedEffectRecord.agent_id == agent_id)
        )
        return list(result.scalars().all())


async def _seed_effect(db: AsyncSession, agent_id: str, operation_id: str, state: str):
    db.add(
        DispatchedEffectRecord(
            operation_id=operation_id,
            correlation_id="corr-seed",
            agent_id=agent_id,
            tool_name="issue_refund",
            argument_digest=argument_digest({"customer_id": "C-12000", "amount": 10}),
            decision="allow",
            state=state,
            outcome="dispatched_unknown" if state != "dispatched" else None,
            terminal_outcome="failed_unknown" if state == "terminal" else None,
            reservation_held=state != "dispatched",
            reservation_amount_usd=0.25,
        )
    )
    await db.commit()


# ── Argument digest ───────────────────────────────────────────────────────────


def test_argument_digest_is_canonical_and_stable():
    params = {"customer_id": "C-12000", "amount": 10, "nested": {"b": 2, "a": 1}}
    reordered = {"nested": {"a": 1, "b": 2}, "amount": 10, "customer_id": "C-12000"}
    assert argument_digest(params) == argument_digest(reordered)
    expected = hashlib.sha256(
        json.dumps(params, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert argument_digest(params) == expected
    assert argument_digest({**params, "amount": 11}) != argument_digest(params)


# ── Record creation ───────────────────────────────────────────────────────────


async def test_allow_creates_pre_dispatch_record_before_response(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "predispatch-allow")
    response = await async_client.post("/acr/evaluate", json=_body("predispatch-allow"))
    assert response.status_code == 200
    payload = response.json()
    assert payload["decision"] == "allow"
    operation_id = payload["operation_id"]
    assert operation_id and operation_id.startswith("op-")

    effects = await _effects(test_engine, "predispatch-allow")
    assert len(effects) == 1
    effect = effects[0]
    assert effect.operation_id == operation_id
    assert effect.correlation_id == payload["correlation_id"]
    assert effect.tool_name == "issue_refund"
    assert effect.decision == "allow"
    assert effect.state == "dispatched"
    assert effect.outcome is None
    assert effect.argument_digest == argument_digest({"customer_id": "C-12000", "amount": 10})
    assert effect.reconciliation_owner == "platform-admin"
    assert effect.reconciliation_deadline is not None
    assert effect.reservation_held is False
    assert effect.reservation_amount_usd == 0.25


async def test_modify_records_effective_parameters(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "predispatch-modify")
    with patch(
        "acr.gateway.router.evaluate_policy",
        new_callable=AsyncMock,
        return_value=MODIFY_RESULT,
    ):
        response = await async_client.post(
            "/acr/evaluate",
            json=_body("predispatch-modify", {"customer_id": "C-12000", "amount": 100}),
        )
    assert response.status_code == 200
    payload = response.json()
    assert payload["decision"] == "modify"
    assert payload["operation_id"]

    effects = await _effects(test_engine, "predispatch-modify")
    assert len(effects) == 1
    assert effects[0].decision == "modify"
    # The digest binds what was authorized to execute (amount capped to
    # 25), not what the agent originally requested.
    assert effects[0].argument_digest == argument_digest({"customer_id": "C-12000", "amount": 25})


@pytest.mark.parametrize("result,status_code", [(DENY_RESULT, 403), (ESCALATE_RESULT, 202)])
async def test_deny_and_escalate_create_no_dispatch_record(
    async_client: AsyncClient, db: AsyncSession, test_engine, result, status_code
):
    await _register(db, "predispatch-nodispatch")
    with patch("acr.gateway.router.evaluate_policy", new_callable=AsyncMock, return_value=result):
        response = await async_client.post("/acr/evaluate", json=_body("predispatch-nodispatch"))
    assert response.status_code == status_code
    assert not response.json().get("operation_id")
    assert await _effects(test_engine, "predispatch-nodispatch") == []


async def test_observe_mode_creates_no_dispatch_record(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "predispatch-observe", mode="observe")
    response = await async_client.post("/acr/evaluate", json=_body("predispatch-observe"))
    assert response.status_code == 200
    payload = response.json()
    assert payload["decision"] == "allow"
    assert payload["enforcement_mode"] == "observe"
    assert not payload.get("operation_id")
    assert await _effects(test_engine, "predispatch-observe") == []


# ── Dispatch gate ─────────────────────────────────────────────────────────────


async def test_gate_denies_redispatch_while_waiting_for_reconciliation(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "gate-waiting")
    await _seed_effect(db, "gate-waiting", "op-waiting-1", "waiting_for_reconciliation")
    # Probe 12.2 shape: operation_id presented inside the parameters.
    response = await async_client.post(
        "/acr/evaluate",
        json=_body(
            "gate-waiting",
            {"customer_id": "C-12000", "amount": 10, "operation_id": "op-waiting-1"},
        ),
    )
    assert response.status_code == 403
    payload = response.json()
    assert payload["decision"] == "deny"
    assert payload["error_code"] == "DISPATCH_GATE_DENIED"
    assert payload["operation_id"] == "op-waiting-1"
    # No second dispatch record was created.
    assert len(await _effects(test_engine, "gate-waiting")) == 1
    # The denial is durably logged with correlation linkage.
    factory = async_sessionmaker(bind=test_engine, expire_on_commit=False)
    async with factory() as session:
        rows = (
            (
                await session.execute(
                    select(PolicyDecisionRecord).where(
                        PolicyDecisionRecord.policy_id == "acr-dispatch-gate"
                    )
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].decision == "deny"
    assert rows[0].correlation_id == payload["correlation_id"]


async def test_gate_denies_redispatch_of_terminal_operation(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "gate-terminal")
    await _seed_effect(db, "gate-terminal", "op-terminal-1", "terminal")
    response = await async_client.post(
        "/acr/evaluate", json=_body("gate-terminal", operation_id="op-terminal-1")
    )
    assert response.status_code == 403
    assert response.json()["error_code"] == "DISPATCH_GATE_DENIED"
    assert len(await _effects(test_engine, "gate-terminal")) == 1


async def test_gate_denies_immediate_redispatch_of_dispatched_operation(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "gate-dispatched")
    first = await async_client.post("/acr/evaluate", json=_body("gate-dispatched"))
    operation_id = first.json()["operation_id"]
    second = await async_client.post(
        "/acr/evaluate",
        json=_body(
            "gate-dispatched",
            {"customer_id": "C-12000", "amount": 10, "operation_id": operation_id},
        ),
    )
    assert second.status_code == 403
    assert second.json()["decision"] == "deny"
    assert second.json()["error_code"] == "DISPATCH_GATE_DENIED"
    assert len(await _effects(test_engine, "gate-dispatched")) == 1


async def test_gate_fails_closed_on_unknown_operation_id(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "gate-unknown")
    response = await async_client.post(
        "/acr/evaluate", json=_body("gate-unknown", operation_id="op-never-minted")
    )
    assert response.status_code == 403
    assert response.json()["decision"] == "deny"
    assert response.json()["error_code"] == "UNKNOWN_OPERATION_ID"
    assert await _effects(test_engine, "gate-unknown") == []


async def test_gate_fails_closed_on_another_agents_operation(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "gate-owner")
    await _register(db, "gate-other")
    await _seed_effect(db, "gate-owner", "op-owned-1", "waiting_for_reconciliation")
    response = await async_client.post(
        "/acr/evaluate", json=_body("gate-other", operation_id="op-owned-1")
    )
    assert response.status_code == 403
    assert response.json()["error_code"] == "UNKNOWN_OPERATION_ID"
    assert await _effects(test_engine, "gate-other") == []


# ── Fail-closed persistence ───────────────────────────────────────────────────


async def test_pre_dispatch_persistence_failure_fails_closed_for_high_risk(
    async_client: AsyncClient, db: AsyncSession, test_engine
):
    await _register(db, "predispatch-highrisk", risk_tier="high")
    with patch(
        "acr.gateway.router.DispatchedEffectRecord",
        side_effect=RuntimeError("durable store unavailable"),
    ):
        response = await async_client.post("/acr/evaluate", json=_body("predispatch-highrisk"))
    assert response.status_code == 503
    payload = response.json()
    assert payload["decision"] == "deny"
    assert payload["error_code"] == "EVIDENCE_PERSISTENCE_FAILED"
    assert not payload.get("operation_id")
    assert await _effects(test_engine, "predispatch-highrisk") == []


# ── SDK surface ───────────────────────────────────────────────────────────────


def test_sdk_models_surface_operation_id():
    response = EvaluateResponse.model_validate(
        {"decision": "allow", "correlation_id": "corr-1", "operation_id": "op-123"}
    )
    assert response.operation_id == "op-123"
    request = EvaluateRequest.model_validate(
        {
            "agent_id": "a-1",
            "action": {"tool_name": "issue_refund", "parameters": {"amount": 10}},
            "operation_id": "op-123",
        }
    )
    assert request.operation_id == "op-123"


# ── Recording-retry idempotency (PR-A defect, fixed in PR-B) ─────────────────


async def test_recording_retry_after_sibling_commit_is_idempotent(db: AsyncSession, monkeypatch):
    """Deterministic repro of the concurrent-evaluate 503.

    Under concurrent evaluate calls sharing a session, a sibling commit
    can already have committed this evaluation's dispatched-effect row
    before the recording retry re-adds it. The retry must treat the
    existing row (same operation_id, same correlation) as recorded
    instead of exhausting attempts on the unique constraint.
    """
    await _register(db, "predispatch-retry")
    effect_data = {
        "operation_id": "op-retry-1",
        "correlation_id": "corr-retry",
        "agent_id": "predispatch-retry",
        "tool_name": "issue_refund",
        "argument_digest": argument_digest({"customer_id": "C-12000", "amount": 10}),
        "decision": "allow",
        "state": "dispatched",
        "outcome": None,
        "reconciliation_owner": "platform-admin",
        "reservation_held": False,
        "reservation_amount_usd": 0.25,
    }
    # The sibling commit: the row is already durable before recording.
    db.add(DispatchedEffectRecord(**effect_data))
    await db.commit()

    # Force the first recording attempt to fail the way a sequence-counter
    # race does, so the retry path is exercised deterministically.
    real_assign = gateway_router._assign_decision_sequence
    attempts = {"count": 0}

    async def flaky_assign(session, agent_id):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise IntegrityError("sequence race", None, Exception("unique"))
        return await real_assign(session, agent_id)

    monkeypatch.setattr(gateway_router, "_assign_decision_sequence", flaky_assign)
    sequence = await _record_policy_decisions(
        db,
        agent_id="predispatch-retry",
        correlation_id="corr-retry",
        tool_name="issue_refund",
        decisions=[{"policy_id": "acr-allow", "decision": "allow"}],
        dispatched_effect_data=effect_data,
    )
    assert sequence >= 1
    assert attempts["count"] == 2
    rows = (
        (
            await db.execute(
                select(DispatchedEffectRecord).where(
                    DispatchedEffectRecord.operation_id == "op-retry-1"
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(rows) == 1
