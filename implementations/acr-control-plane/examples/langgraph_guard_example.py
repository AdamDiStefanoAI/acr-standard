"""Run deterministic tool calls through a real LangGraph graph and ACR.

From the repository root (Python 3.11 or 3.12):

    python -m pip install -e 'implementations/acr-control-plane[integrations]' 'langgraph>=1.2,<2.0'
    python implementations/acr-control-plane/examples/langgraph_guard_example.py

This default is an explicitly mocked ACR demonstration: it registers an
agent, issues a session, files one report (allowed) and attempts one
forbidden external email (denied) using synthetic gateway responses. No
Docker, no gateway, no LLM, no provider API key, no search service, and no
email service is used. The tools mutate in-memory lists only.

For a real disposable local gateway, start one following the sample agent
setup in sample_agent/README.md, keep EXECUTE_ALLOWED_ACTIONS=false on it
(this example executes allowed tools locally and must not also execute them
remotely), then:

    export ACR_BASE_URL=http://localhost:8000
    export ACR_OPERATOR_API_KEY='<your-local-operator-key>'
    python implementations/acr-control-plane/examples/langgraph_guard_example.py --live

See langgraph_guard_example.md for the offline regression tests.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from langchain_core.messages import AIMessage
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from acr.pillar1_identity.models import AgentRegisterRequest
from acr.sdk import (
    ACRAgentSession,
    ACRClient,
    ACRDeniedError,
    AsyncACRAgentSession,
    build_langchain_tool,
)

AGENT_ID = "langgraph-guard-demo"
ALLOWED_TOOLS = ["file_report"]
FORBIDDEN_TOOLS = ["send_email_external"]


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


def build_graph(
    session: ACRAgentSession | AsyncACRAgentSession,
    reports: list[str],
    external_emails: list[str],
):
    """Build the real tool graph; lists record observable local tool effects."""

    def file_report(title: str) -> str:
        """File a demo internal report in memory."""
        reports.append(title)
        return f"filed: {title}"

    def send_email_external(subject: str) -> str:
        """Record a demo external email in memory (never sends real email)."""
        external_emails.append(subject)
        return f"sent: {subject}"

    tools = [
        build_langchain_tool(file_report, session=session),
        build_langchain_tool(send_email_external, session=session),
    ]
    graph = StateGraph(MessagesState)
    # Propagate ACR denial/escalation to the caller instead of turning it into
    # a normal ToolMessage that an agent might interpret as a successful result.
    graph.add_node("tools", ToolNode(tools, handle_tool_errors=False))
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    return graph.compile()


def tool_call(tool_name: str, arguments: dict[str, str]) -> dict:
    """Supply a deterministic model-style tool call, without invoking a model."""
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[{"name": tool_name, "args": arguments, "id": "demo-call"}],
            )
        ]
    }


def run_demo(client: ACRClient) -> None:
    registration = client.ensure_agent_registered(
        AgentRegisterRequest(
            agent_id=AGENT_ID,
            owner="research@example.com",
            purpose="Demonstrate allowed and denied LangGraph tool calls",
            allowed_tools=ALLOWED_TOOLS,
            forbidden_tools=FORBIDDEN_TOOLS,
        )
    )
    if registration.allowed_tools != ALLOWED_TOOLS or registration.forbidden_tools != FORBIDDEN_TOOLS:
        raise RuntimeError(
            "Existing demo agent has different tool rules; use a fresh disposable stack"
        )
    session = client.issue_agent_session(AGENT_ID)
    reports: list[str] = []
    external_emails: list[str] = []
    graph = build_graph(session, reports, external_emails)

    result = graph.invoke(tool_call("file_report", {"title": "ACR demo"}))
    print(result["messages"][-1].content)
    try:
        graph.invoke(tool_call("send_email_external", {"subject": "ACR demo"}))
    except ACRDeniedError as exc:
        print(f"blocked: {exc}")
    else:
        raise RuntimeError("Expected ACR to deny send_email_external")
    if reports != ["ACR demo"] or external_emails:
        raise RuntimeError("Unexpected tool side effects")
    print(f"Side effects: reports={len(reports)}, external_emails={len(external_emails)}")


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
