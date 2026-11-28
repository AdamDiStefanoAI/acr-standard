"""Guard CrewAI tools with ACR runtime enforcement.

From the repository root (Python 3.11 or 3.12):

    python -m pip install -e implementations/acr-control-plane
    python implementations/acr-control-plane/examples/crewai_guard_example.py

This default is an explicitly mocked ACR demonstration: it registers an
agent, issues a session, allows restart_service and denies delete_database
using synthetic gateway responses. No Docker, no gateway, no CrewAI install
needed. If CrewAI is installed, the tools are real CrewAI @tool objects and
are invoked through real CrewAI tool dispatch; without it, the same guarded
plain functions run instead and the guard behavior is identical.

For a real disposable local gateway:

    export ACR_BASE_URL=http://localhost:8000
    export ACR_OPERATOR_API_KEY='<your-local-operator-key>'
    python implementations/acr-control-plane/examples/crewai_guard_example.py --live

The pattern: build your CrewAI tools the usual way, then pass each one
through guard_crewai_tools. ACR authorizes every call before it executes;
denied actions raise ACRDeniedError and the tool body never runs.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from acr.pillar1_identity.models import AgentRegisterRequest
from acr.sdk import ACRAgentSession, ACRClient, ACRDeniedError
from acr.sdk.crewai import guard_crewai_tools

AGENT_ID = "crewai-guard-demo"
ALLOWED_TOOLS = ["restart_service"]
FORBIDDEN_TOOLS = ["delete_database"]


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


def build_tools(session: ACRAgentSession, calls: dict[str, int]) -> list[Any]:
    """Define the tools, then guard them. Tool bodies count real executions."""

    def restart_service(service_name: str) -> str:
        """Restart a named service."""
        calls["restart_service"] += 1
        return f"restarted {service_name}"

    def delete_database(database_name: str) -> str:
        """Delete a database. Forbidden by policy; every call is denied."""
        calls["delete_database"] += 1
        return f"deleted {database_name}"

    try:
        from crewai.tools import tool as crewai_tool
    except ImportError:
        print("CrewAI not installed: guarding plain functions (same ACR decisions).")
        print("Install it for real CrewAI dispatch: pip install crewai")
        return guard_crewai_tools(
            [restart_service, delete_database],
            session=session,
        )

    print("CrewAI installed: guarding real CrewAI @tool objects.")
    return guard_crewai_tools(
        [
            crewai_tool("restart_service")(restart_service),
            crewai_tool("delete_database")(delete_database),
        ],
        session=session,
    )


def _invoke(tool_like: Any, **kwargs: Any) -> Any:
    """Call a CrewAI tool through .run when present, else call it directly."""
    run = getattr(tool_like, "run", None)
    if callable(run):
        return run(**kwargs)
    return tool_like(**kwargs)


def run_demo(client: ACRClient) -> None:
    registration = client.ensure_agent_registered(
        AgentRegisterRequest(
            agent_id=AGENT_ID,
            owner="ops@example.com",
            purpose="Demonstrate ACR-guarded CrewAI tools",
            allowed_tools=ALLOWED_TOOLS,
            forbidden_tools=FORBIDDEN_TOOLS,
        )
    )
    if registration.allowed_tools != ALLOWED_TOOLS or registration.forbidden_tools != FORBIDDEN_TOOLS:
        raise RuntimeError(
            "Existing demo agent has different tool rules; use a fresh disposable stack"
        )
    session = client.issue_agent_session(AGENT_ID)

    calls = {"restart_service": 0, "delete_database": 0}
    guarded_tools = build_tools(session, calls)
    restart_service, delete_database = guarded_tools

    # Allowed action: ACR authorizes, the tool runs.
    print(_invoke(restart_service, service_name="api"))

    # Forbidden action: ACR denies BEFORE the tool runs. It never executes.
    try:
        _invoke(delete_database, database_name="customers")
    except ACRDeniedError as exc:
        print(f"DENIED before execution: {exc}")
    else:
        raise RuntimeError("Expected ACR to deny delete_database")

    if calls != {"restart_service": 1, "delete_database": 0}:
        raise RuntimeError(f"Unexpected tool side effects: {calls}")
    print(f"Verified tool calls: restart_service={calls['restart_service']}, "
          f"delete_database={calls['delete_database']}")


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
        print("LIVE disposable local gateway; local in-memory tools only.")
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
