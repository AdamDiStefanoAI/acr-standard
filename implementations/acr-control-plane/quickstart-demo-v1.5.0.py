"""ACR v1.5.0 demo: denied action + signed audit-log export (no-Docker path).

Runs the real reference-implementation code at HEAD (5 commits past the
v1.5.0 tag):

  * Real SDK enforcement: ``ACRClient`` / ``ACRAgentSession`` / ``guard_tool``
    from ``acr.sdk``. A deny raises ``ACRDeniedError`` before the tool runs.
  * Real audit export: the denied decision is recorded as a real
    ``ACRTelemetryEvent`` (Pillar 4 schema), hash-chained with the real
    ``payload_sha256`` / ``sign_payload_hash`` helpers, and exported with the
    real ``build_evidence_bundle`` into a signed ``.evidence.zip``
    (manifest.json + events.jsonl + checksums.sha256 + bundle.signature).

Boundary, stated on screen: there is no Docker in this environment, so the
gateway side is the same ``httpx.MockTransport`` pattern as the repo's own
``examples/quickstart_no_docker.py``. The policy verdict itself is synthetic
(``delete_customer`` is forbidden, ``refund_customer`` is allowed). What is
real: SDK enforcement, the telemetry schema, the hash chain, and the signed
evidence bundle. No live gateway, no Rego, no Postgres, no persisted
server-side evidence.

Usage:
    ACR_VERSION=1.5.0 .venv/bin/python quickstart-demo-v1.5.0.py
"""

from __future__ import annotations

import json
import zipfile

import httpx

from acr import __version__ as acr_version
from acr.common.time import iso_utcnow
from acr.pillar4_observability.evidence import build_evidence_bundle
from acr.pillar4_observability.integrity import (
    payload_sha256,
    remove_integrity_metadata,
    sign_payload_hash,
    verify_event_chain,
)
from acr.pillar4_observability.schema import (
    ACRTelemetryEvent,
    AcrControlPlaneMetadata,
    AgentTelemetryObject,
    ExecutionObject,
    IntegrityMetadata,
    OutputObject,
    PolicyResult,
    RequestTelemetryObject,
    TelemetryMetadata,
)
from acr.sdk import ACRAgentSession, ACRClient, ACRDeniedError, guard_tool

AGENT_ID = "support-bot"
BUNDLE_CORRELATION_ID = "demo-corr-002"


def _mock_gateway(request: httpx.Request) -> httpx.Response:
    """Same verdicts as examples/quickstart_no_docker.py: allow refund, deny delete."""
    body = json.loads(request.content)
    tool_name = body.get("action", {}).get("tool_name", "")
    if tool_name == "delete_customer":
        return httpx.Response(
            200,
            json={
                "decision": "deny",
                "reason": "delete_customer is in the agent's forbidden_tools list",
                "error_code": "TOOL_FORBIDDEN",
                "correlation_id": BUNDLE_CORRELATION_ID,
            },
        )
    return httpx.Response(
        200,
        json={
            "decision": "allow",
            "reason": "refund_customer is in the agent's allowed_tools list",
            "correlation_id": "demo-corr-001",
            "latency_ms": 12,
        },
    )


def _telemetry_event_for_denial(response, *, tool_name: str, parameters: dict) -> dict:
    """Build a signed Pillar 4 telemetry event from the real EvaluateResponse."""
    event = ACRTelemetryEvent(
        event_type="policy_decision",
        agent=AgentTelemetryObject(
            agent_id=AGENT_ID,
            purpose="Customer support agent demo",
            version=acr_version,
        ),
        request=RequestTelemetryObject(
            request_id=response.correlation_id or BUNDLE_CORRELATION_ID,
            tool_name=tool_name,
            parameters=parameters,
            description="Delete a customer record.",
        ),
        execution=ExecutionObject(start_time=iso_utcnow()),
        policies=[
            PolicyResult(
                policy_id="forbidden_tools",
                policy_name="Forbidden tools list",
                decision="deny",
                reason=response.reason,
                triggered_rules=[],
            )
        ],
        output=OutputObject(decision="deny", reason=response.reason),
        metadata=TelemetryMetadata(
            environment="demo",
            acr_control_plane=AcrControlPlaneMetadata(version=acr_version),
        ),
    )
    data = event.model_dump(mode="json")
    payload_hash = payload_sha256(remove_integrity_metadata(data))
    data["metadata"]["integrity"] = IntegrityMetadata(
        payload_sha256=payload_hash,
        previous_event_sha256=None,
        record_signature=sign_payload_hash(payload_hash, None),
    ).model_dump(mode="json")
    ACRTelemetryEvent.model_validate(data)  # signed event must still satisfy the schema
    return data


def main() -> None:
    print(f"ACR reference implementation version: {acr_version}")
    print("Gateway: no-Docker mock (same pattern as examples/quickstart_no_docker.py)")
    print()

    transport = httpx.MockTransport(_mock_gateway)
    client = ACRClient(
        base_url="http://gateway.local",
        operator_api_key="demo-key",
        client=httpx.Client(transport=transport, base_url="http://gateway.local"),
    )
    session = ACRAgentSession(client=client, agent_id=AGENT_ID, access_token="demo-token")

    tool_calls = {"refund_customer": 0, "delete_customer": 0}

    def refund_customer(customer_id: str, amount_usd: float) -> str:
        tool_calls["refund_customer"] += 1
        return f"refunded ${amount_usd} to {customer_id}"

    def delete_customer(customer_id: str) -> str:
        tool_calls["delete_customer"] += 1
        return f"deleted {customer_id}"

    refund_customer = guard_tool(refund_customer, session=session)
    delete_customer = guard_tool(delete_customer, session=session)

    # Allowed action: ACR authorizes, the function runs.
    print(refund_customer("cus_123", 25.00))
    assert tool_calls["refund_customer"] == 1

    # Forbidden action: ACR denies BEFORE the function runs. It never executes.
    denial_response = None
    try:
        delete_customer("cus_123")
    except ACRDeniedError as exc:
        denial_response = exc.response
        print(f"DENIED before execution: {exc}")
    assert denial_response is not None, "Denied action must raise ACRDeniedError"
    assert tool_calls["delete_customer"] == 0, "Denied tool must never run"
    assert denial_response.decision == "deny"
    assert denial_response.correlation_id == BUNDLE_CORRELATION_ID
    print(
        f"Verified tool calls: refund_customer={tool_calls['refund_customer']}, "
        f"delete_customer={tool_calls['delete_customer']}"
    )
    print()

    # Audit-log export: package the denied decision as a signed evidence bundle.
    print("Exporting audit log for the denied action...")
    event = _telemetry_event_for_denial(
        denial_response,
        tool_name="delete_customer",
        parameters={"customer_id": "cus_123"},
    )
    chain = verify_event_chain([event])
    assert chain["chain_valid"], f"hash chain invalid: {chain['invalid_reasons']}"
    print(f"Hash chain verified: {chain['verified_events']} event(s), "
          f"chain_valid={chain['chain_valid']}")
    bundle = build_evidence_bundle(
        correlation_id=BUNDLE_CORRELATION_ID, events=[event]
    )
    with open(bundle.filename, "wb") as fh:
        fh.write(bundle.bytes_data)
    print(f"Wrote {bundle.filename} ({len(bundle.bytes_data)} bytes, sha256={bundle.sha256})")
    print("Audit export contains the denied action: see manifest.json + events.jsonl")


if __name__ == "__main__":
    main()
