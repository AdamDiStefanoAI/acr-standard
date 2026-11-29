"""Guard a plain Python function with ACR, using a decorator.

No framework dependency. From the repository root (Python 3.11 or 3.12):

    python -m pip install -e implementations/acr-control-plane
    python implementations/acr-control-plane/examples/decorator_guard_example.py

This default is an explicitly mocked ACR demonstration: it registers an
agent, issues a session, allows refund_customer and denies delete_customer
using synthetic gateway responses. No Docker and no gateway needed.

For a real disposable local gateway:

    export ACR_BASE_URL=http://localhost:8000
    export ACR_OPERATOR_API_KEY='<your-local-operator-key>'
    python implementations/acr-control-plane/examples/decorator_guard_example.py --live

The pattern: bind guard_tool to your agent session once with
functools.partial, then decorate any function with it. ACR authorizes every
call before the function body runs; a denied call raises ACRDeniedError and
the body never executes. The undecorated call form is equivalent:

    refund_customer = guard_tool(refund_customer, session=session)
"""

from __future__ import annotations

import argparse
import functools
import json
import os
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

from acr.pillar1_identity.models import AgentRegisterRequest
from acr.sdk import ACRAgentSession, ACRClient, ACRDeniedError, guard_tool

AGENT_ID = "decorator-guard-demo"
ALLOWED_TOOLS = ["refund_customer"]
FORBIDDEN_TOOLS = ["delete_customer"]


def _mock_gateway(request: httpx.Request) -> httpx.Response:
    """Synthetic onboarding and allow/deny; never contacts a gateway."""
    if request.method == "POST" and request.url.path == "/acr/agents":
        registration = json.loads(request.content)
        now = datetime.now(UTC).isoformat()
        return httpx.Response(
            201,
            json={
                **registration,
                "is_active": True,
                "parent_agent_id": None,
                "health_status": "unknown",
                "last_heartbeat_at": None,
                "created_at": now,
                "updated_at": now,
            },
        )
    if request.method == "POST" and request.url.path == f"/acr/agents/{AGENT_ID}/token":
        return httpx.Response(
            200,
            json={
                "agent_id": AGENT_ID,
                "access_token": "synthetic-demo-token",
                "token_type": "bearer",
                "expires_in_seconds": 3600,
            },
        )
    if request.method != "POST" or request.url.path != "/acr/evaluate":
        raise AssertionError(f"Unexpected demo request: {request.method} {request.url.path}")
    tool_name = json.loads(request.content).get("action", {}).get("tool_name", "")
    allowed = tool_name in ALLOWED_TOOLS
    return httpx.Response(
        200 if allowed else 403,
        json={
            "decision": "allow" if allowed else "deny",
            "reason": f"{tool_name} is {'allowed' if allowed else 'forbidden'} for this demo agent",
            "correlation_id": "synthetic-demo-allow" if allowed else "synthetic-demo-deny",
        },
    )


def run_demo(client: ACRClient) -> None:
    registration = client.ensure_agent_registered(
        AgentRegisterRequest(
            agent_id=AGENT_ID,
            owner="support@example.com",
            purpose="Demonstrate ACR-guarded plain functions",
            allowed_tools=ALLOWED_TOOLS,
            forbidden_tools=FORBIDDEN_TOOLS,
        )
    )
    if registration.allowed_tools != ALLOWED_TOOLS or registration.forbidden_tools != FORBIDDEN_TOOLS:
        raise RuntimeError(
            "Existing demo agent has different tool rules; use a fresh disposable stack"
        )
    session = client.issue_agent_session(AGENT_ID)

    # Bind the session once; every decorated function is then guarded.
    guard = functools.partial(guard_tool, session=session)

    # Count executions inside the actual function bodies, not in the wrappers.
    calls = {"refund_customer": 0, "delete_customer": 0}

    @guard
    def refund_customer(customer_id: str, amount_usd: float) -> str:
        """Issue a refund to a customer."""
        calls["refund_customer"] += 1
        return f"refunded ${amount_usd} to {customer_id}"

    @guard
    def delete_customer(customer_id: str) -> str:
        """Delete a customer record. Forbidden by policy; every call is denied."""
        calls["delete_customer"] += 1
        return f"deleted {customer_id}"

    # Allowed action: ACR authorizes, the function runs.
    print(refund_customer("cus_123", 25.00))

    # Forbidden action: ACR denies BEFORE the function runs. It never executes.
    try:
        delete_customer("cus_123")
    except ACRDeniedError as exc:
        print(f"DENIED before execution: {exc}")
    else:
        raise RuntimeError("Expected ACR to deny delete_customer")

    if calls != {"refund_customer": 1, "delete_customer": 0}:
        raise RuntimeError(f"Unexpected function side effects: {calls}")
    print(f"Verified function calls: refund_customer={calls['refund_customer']}, "
          f"delete_customer={calls['delete_customer']}")


def _local_gateway_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Use an http://localhost, 127.0.0.1, or [::1] disposable gateway URL")
    return value.rstrip("/")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Use the disposable local ACR gateway")
    args = parser.parse_args(argv)
    if args.live:
        base_url = _local_gateway_url(os.getenv("ACR_BASE_URL", "http://localhost:8000"))
        key = os.environ.get("ACR_OPERATOR_API_KEY")
        if not key:
            raise ValueError(
                "ACR_OPERATOR_API_KEY is required for --live; see the module docstring"
            )
        print("LIVE disposable local gateway; local in-memory functions only.")
        with ACRClient(base_url=base_url, operator_api_key=key) as client:
            run_demo(client)
    else:
        print("MOCK gateway: no real ACR policy evaluation or audit persistence.")
        with ACRClient(
            base_url="http://gateway.local",
            operator_api_key="synthetic-demo-key",
            transport=httpx.MockTransport(_mock_gateway),
        ) as client:
            run_demo(client)


if __name__ == "__main__":
    main()
