# ACR Control Plane: no-Docker quickstart

Run the real gateway in-process, register an agent, allow one action, and
watch a forbidden action get denied before it executes. No Docker, no
Postgres, no Redis, no OPA. About 5 minutes, Python 3.11 or newer.

ACR is Agentic Control at Runtime.

## What this proves

The demo runs the actual gateway app in-process over an in-memory ASGI
transport. Real pieces: HTTP routing, operator auth, agent registration,
JWT agent tokens, the evaluate path (identity, containment checks,
rate-limit and spend accounting), and durable decision recording in
SQLite. After the run, the demo database holds 2 recorded policy
decisions and 2 telemetry events.

Two pieces are stubbed, because they need external services. The demo
says so in its own output.

| Piece | Status in this demo |
| --- | --- |
| Policy decision | Local Python function, stands in for OPA/Rego. Allows tools in `allowed_tools`, denies tools in `forbidden_tools`. |
| Kill switch | Stubbed to "not killed". The real check reads Redis, which is not running here. |
| Everything else on the evaluate path | Real gateway code. |

This demo does not cover real Rego policies, approvals, the kill switch,
evidence review, or production deployment. For those, use the Docker
Compose quick start in the implementation README.

## 1. Install

```bash
python3 -m venv /tmp/acr-quickstart-venv
source /tmp/acr-quickstart-venv/bin/activate
pip install "acr-control-plane==1.5.0" aiosqlite
```

`aiosqlite` is the async SQLite driver for the demo database file. It is
not a runtime dependency of the control plane itself.

## 2. Get the demo script

In a checkout of the repo, it is
`implementations/acr-control-plane/examples/quickstart_in_process.py`.
Without a checkout, save the listing below as `quickstart_in_process.py`.
The file and this listing are the same script.

```python
"""
ACR Control Plane - no-Docker quickstart (real in-process gateway).

Runs the actual gateway app in-process over an ASGI transport: real HTTP
routing, real operator auth, real agent registration, real JWT agent
tokens, real durable decision recording in SQLite. No Docker, no
Postgres, no Redis, no OPA.

Two pieces are deliberately stubbed, because they need external services:

1. The policy decision itself. A local function stands in for OPA/Rego:
   it allows tools in the agent's allowed_tools list and denies tools in
   forbidden_tools. The rest of the evaluate path (identity, containment
   checks, rate-limit and spend accounting, decision recording) is real.
2. The kill switch. It reads Redis, which is not running here, so the
   check is stubbed to "not killed". A killed agent can never be observed
   in this demo; that is the point of the stub, not a gap in the demo.

For real Rego policies, persisted evidence review, approvals, and the
kill switch, follow the Docker Compose quick start in the README and
register an agent with a real gateway.

Install and run (Python 3.11+):

    pip install "acr-control-plane==1.5.0" aiosqlite
    python quickstart_in_process.py

aiosqlite is the async SQLite driver for the demo database file. It is
not a runtime dependency of the control plane itself.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from pathlib import Path

# --- Environment, set BEFORE importing acr: settings and the database
# engines are built at import time from these variables. ---
_DEMO_DIR = Path(tempfile.mkdtemp(prefix="acr-quickstart-"))
_DB_PATH = _DEMO_DIR / "acr-quickstart.db"
os.environ["ACR_ENV"] = "development"
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{_DB_PATH}"
# Redis is not running. This explicit opt-in lets the gateway degrade
# gracefully (rate-limit and spend counters read as zero) instead of
# failing closed. Development-only; never set it in production.
os.environ["ALLOW_DEGRADED_DEPENDENCIES"] = "true"
# Demo operator key. Format: {"<key>": {"subject": ..., "roles": [...]}}.
os.environ["OPERATOR_API_KEYS_JSON"] = json.dumps(
    {
        "demo-operator-key": {
            "subject": "quickstart-operator",
            "roles": ["agent_admin", "security_admin", "auditor"],
        }
    }
)

import httpx  # noqa: E402
from httpx import ASGITransport  # noqa: E402

import acr.gateway.router as gateway_router  # noqa: E402
from acr.db.database import Base, engine  # noqa: E402
from acr.main import app  # noqa: E402
from acr.pillar1_identity.models import AgentRegisterRequest  # noqa: E402
from acr.pillar2_policy.models import PolicyDecision, PolicyEvaluationResult  # noqa: E402
from acr.sdk import AsyncACRClient  # noqa: E402
from acr.sdk.errors import ACRDeniedError  # noqa: E402
from acr.sdk.langgraph import guard_async_tool  # noqa: E402


async def _local_is_killed(agent_id: str) -> bool:
    """Kill-switch stub: no Redis here, so no agent is killed."""
    return False


async def _local_evaluate_policy(
    *, agent_manifest: dict, action: dict, context: dict
) -> PolicyEvaluationResult:
    """Local policy function standing in for OPA/Rego.

    Denies tools in the agent's forbidden_tools list, denies tools that
    are in neither list, and allows tools in allowed_tools. This is the
    only decision logic in the demo that is not the real gateway.
    """
    tool_name = action.get("tool_name", "")
    forbidden = agent_manifest.get("forbidden_tools") or []
    allowed = agent_manifest.get("allowed_tools") or []
    if tool_name in forbidden:
        return PolicyEvaluationResult(
            final_decision="deny",
            decisions=[
                PolicyDecision(
                    policy_id="quickstart-forbidden-tools",
                    decision="deny",
                    reason=f"{tool_name} is in the agent's forbidden_tools list",
                )
            ],
            reason=f"{tool_name} is in the agent's forbidden_tools list",
        )
    if allowed and tool_name not in allowed:
        return PolicyEvaluationResult(
            final_decision="deny",
            decisions=[
                PolicyDecision(
                    policy_id="quickstart-allowed-tools",
                    decision="deny",
                    reason=f"{tool_name} is not in the agent's allowed_tools list",
                )
            ],
            reason=f"{tool_name} is not in the agent's allowed_tools list",
        )
    return PolicyEvaluationResult(
        final_decision="allow",
        decisions=[
            PolicyDecision(
                policy_id="quickstart-allowed-tools",
                decision="allow",
                reason=f"{tool_name} is in the agent's allowed_tools list",
            )
        ],
        reason=f"{tool_name} is in the agent's allowed_tools list",
    )


async def main() -> None:
    # Create the gateway tables in the SQLite demo database. In
    # production this is Alembic's job, not create_all.
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Install the two stubs at the router's import site, the same place
    # the test suite patches them.
    gateway_router.is_agent_killed = _local_is_killed
    gateway_router.evaluate_policy = _local_evaluate_policy

    transport = ASGITransport(app=app)
    client = AsyncACRClient(
        base_url="http://gateway.local",
        operator_api_key="demo-operator-key",
        transport=transport,
    )
    async with client:
        health = await client.get_health()
        # Health reports the gateway's internal version string, which
        # lags the package version; status is the signal that matters.
        print(f"Gateway healthy: status={health['status']} env={health['env']}")

        agent = await client.register_agent(
            AgentRegisterRequest(
                agent_id="support-bot",
                owner="quickstart@example.com",
                purpose="Handle customer support tickets",
                risk_tier="medium",
                allowed_tools=["refund_customer"],
                forbidden_tools=["delete_customer"],
            )
        )
        print(f"Registered agent: {agent.agent_id}")

        session = await client.issue_agent_session("support-bot")
        print(f"Issued agent token for: {session.agent_id}")

        # Count executions inside the actual tool bodies, not the wrappers.
        tool_calls = {"refund_customer": 0, "delete_customer": 0}

        def refund_customer(customer_id: str, amount_usd: float) -> str:
            """Issue a refund to a customer."""
            tool_calls["refund_customer"] += 1
            return f"refunded ${amount_usd} to {customer_id}"

        def delete_customer(customer_id: str) -> str:
            """Delete a customer record."""
            tool_calls["delete_customer"] += 1
            return f"deleted {customer_id}"

        # Wrap any function: ACR authorizes it before it executes.
        refund_customer = guard_async_tool(refund_customer, session=session)
        delete_customer = guard_async_tool(delete_customer, session=session)

        # Allowed action: the gateway authorizes, the function runs.
        print(await refund_customer("cus_123", 25.00))
        assert tool_calls["refund_customer"] == 1, "Allowed tool must run exactly once"

        # Forbidden action: the gateway denies BEFORE the function runs.
        denial_observed = False
        try:
            await delete_customer("cus_123")
        except ACRDeniedError as exc:
            denial_observed = True
            print(f"DENIED before execution: {exc}")

        assert tool_calls["delete_customer"] == 0, "Denied tool must never run"
        assert denial_observed, "Denied action must raise ACRDeniedError"
        print(
            f"Verified tool calls: refund_customer={tool_calls['refund_customer']}, "
            f"delete_customer={tool_calls['delete_customer']}"
        )

    print(f"\nDemo database (decisions recorded here): {_DB_PATH}")
    print("Policy decisions were made by the local stub, not OPA/Rego.")
    print("Next step: follow the Docker Compose quick start in the README")
    print("and register an agent with a real gateway for real Rego policies.")


if __name__ == "__main__":
    asyncio.run(main())
```

## 3. Run it

```bash
python quickstart_in_process.py
```

Expected output (JSON log lines from the gateway omitted):

```text
Gateway healthy: status=healthy env=development
Registered agent: support-bot
Issued agent token for: support-bot
refunded $25.0 to cus_123
DENIED before execution: delete_customer is in the agent's forbidden_tools list
Verified tool calls: refund_customer=1, delete_customer=0

Demo database (decisions recorded here): /tmp/acr-quickstart-XXXXXXXX/acr-quickstart.db
Policy decisions were made by the local stub, not OPA/Rego.
Next step: follow the Docker Compose quick start in the README
and register an agent with a real gateway for real Rego policies.
```

The two lines that matter: `refund_customer` ran once, and
`delete_customer` raised `ACRDenie
...[truncated 2085 chars]