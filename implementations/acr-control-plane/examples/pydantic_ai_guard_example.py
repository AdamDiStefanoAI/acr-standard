"""Exercise the ACR decision before running a synthetic Pydantic AI tool."""

from __future__ import annotations

import json
from typing import Literal

import httpx
from pydantic_ai import Tool

from acr.sdk import ACRAgentSession, ACRClient, ACRDeniedError, ACREscalatedError, guard_tool

Decision = Literal["allow", "deny", "escalate"]
STATUS = {"allow": 200, "deny": 403, "escalate": 202}


def run_scenario(decision: Decision) -> dict[str, object]:
    calls: list[str] = []

    def update_ticket(ticket_id: str) -> dict[str, str]:
        """Update a synthetic support ticket in memory."""
        calls.append(ticket_id)
        return {"ticket_id": ticket_id, "status": "updated"}

    def mock_gateway(request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or request.url != "https://acr.example.test/acr/evaluate":
            raise AssertionError(f"Unexpected demo request: {request.method} {request.url}")
        if request.headers.get("authorization") != "Bearer synthetic-token":
            raise AssertionError("Missing synthetic session authorization")
        action = json.loads(request.content)["action"]
        if action["tool_name"] != "update_ticket" or action["parameters"] != {
            "ticket_id": "TICKET-1"
        }:
            raise AssertionError(f"Unexpected tool action: {action}")
        response = {"decision": decision, "reason": f"Simulated {decision}"}
        if decision == "escalate":
            response["approval_request_id"] = "synthetic-approval-1"
        return httpx.Response(STATUS[decision], json=response)

    with ACRClient(
        base_url="https://acr.example.test", transport=httpx.MockTransport(mock_gateway)
    ) as client:
        session = ACRAgentSession(
            client=client, agent_id="pydantic_ai-demo", access_token="synthetic-token"
        )
        guarded = guard_tool(update_ticket, session=session)
        tool = Tool(guarded, takes_ctx=False)
        result = None
        approval = None
        try:
            result = tool.function(ticket_id="TICKET-1")
            outcome = "allow"
        except ACRDeniedError:
            outcome = "deny"
        except ACREscalatedError as error:
            outcome = "escalate"
            approval = error.response.approval_request_id

    return {
        "decision": outcome,
        "tool_calls": len(calls),
        "result": result,
        "approval_request_id": approval,
    }


if __name__ == "__main__":
    for scenario in ("allow", "deny", "escalate"):
        print(json.dumps(run_scenario(scenario)))
