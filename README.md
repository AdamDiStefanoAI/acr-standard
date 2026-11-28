<div align="center">

<img src="https://runtimecontrol.io/assets/ACR_1.png" alt="ACR Standard" width="780" />

# **ACR Standard**
### ACR: Agentic Control at Runtime

**The control plane your agents need before they touch production.**

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=for-the-badge)](LICENSE)
[![Specification](https://img.shields.io/badge/specification-1.3.0-00d4ff.svg?style=for-the-badge)](docs)
[![Reference implementation](https://img.shields.io/badge/reference_implementation-1.5.0-blue.svg?style=for-the-badge)](implementations/acr-control-plane/README.md)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg?style=for-the-badge&logo=python&logoColor=white)]()

**[Try it](#try-it-in-30-seconds)** · **[The problem](#the-problem)** · **[The six pillars](#the-six-pillars)** · **[Run the gateway](#run-the-gateway)** · **[Architecture](#architecture)** · **[Adopt ACR](./ADOPTION.md)**

</div>

## Try it in 30 seconds

```bash
pip install acr-control-plane==1.5.0
```

```python
from acr.sdk import ACRClient, ACRDeniedError, guard_tool
from acr.pillar1_identity.models import AgentRegisterRequest

client = ACRClient(base_url="http://localhost:8000", operator_api_key="dev-operator-key")
client.ensure_agent_registered(AgentRegisterRequest(
    agent_id="support-bot",
    owner="support@example.com",
    purpose="Handle governed support actions",
    allowed_tools=["refund_customer"],
    forbidden_tools=["delete_customer"],
))
session = client.issue_agent_session("support-bot")

def refund_customer(customer_id: str, amount_usd: float) -> str:
    """Issue a refund to a customer."""
    return f"refunded ${amount_usd} to {customer_id}"

def delete_customer(customer_id: str) -> str:
    """Delete a customer record."""
    return f"deleted {customer_id}"

# Wrap any function: ACR authorizes it BEFORE it executes.
refund_customer = guard_tool(refund_customer, session=session)
delete_customer = guard_tool(delete_customer, session=session)

refund_customer("cus_123", 25.00)   # allowed: runs, logged, attributed

try:
    delete_customer("cus_123")
except ACRDeniedError:
    print("denied before execution: delete_customer is forbidden for this agent")
```

What just happened:

- `guard_tool` asks the gateway for a decision before the wrapped function runs. The function body is never reached on a deny.
- On allow, the function runs with the approved parameters and the decision is recorded with a correlation ID.
- On deny, `ACRDeniedError` is raised and the action never executes.
- On escalate, `ACREscalatedError` is raised and the action waits on a named human approver. It does not run until that approver decides.

This example talks to a gateway at `http://localhost:8000`. Start one with [Run the gateway](#run-the-gateway) below. No Docker on your machine? Run the same pattern against a mocked gateway with [`examples/quickstart_no_docker.py`](implementations/acr-control-plane/examples/quickstart_no_docker.py). It verifies the SDK guard locally in about a minute. It does not test real policy decisions, persisted evidence, approvals, or the kill switch.

Async tools use `guard_async_tool`. LangChain and LangGraph use `build_langchain_tool`. CrewAI uses `guard_crewai_tool` and `guard_crewai_tools`. OpenAI Agents SDK uses `guard_openai_tool` and `guard_openai_tools`. See the [SDK guide](implementations/acr-control-plane/docs/sdk.md).

## The problem

Your governance program stops at the moment your agents go into production. Model cards, pre-deployment reviews, and framework documentation happen before an agent runs. They produce binders, not brakes.

The moment an agent starts accessing customer data, calling APIs, issuing refunds, or filing tickets on your behalf, design-time controls have nothing to enforce against. A compliant agent on day one can drift, be manipulated, or behave unexpectedly on day ninety, and nothing in the stack notices, throttles, or stops it.

ACR defines runtime controls for autonomous AI. It is the part of the governance program that executes.

## What ACR is

ACR is a policy-enforcing gateway for AI agents. Every protected action an agent wants to take goes through `POST /acr/evaluate` and gets an `allow`, `deny`, `modify`, or `escalate` decision before anything executes. It does not replace your AI governance program. It is the enforcement point that program has been missing.

## The six pillars

| # | Pillar | What it answers |
|---|---|---|
| 1 | **Identity and Purpose Binding** | Is this really our agent, and is it doing what we hired it to do? |
| 2 | **Behavioral Policy Enforcement** | Is this specific action allowed by our policy, right now? |
| 3 | **Autonomy Drift Detection** | Is this agent behaving the way it did last week? |
| 4 | **Execution Observability** | Can we prove what happened, to whom, when, and why? |
| 5 | **Self-Healing Containment** | If it starts misbehaving, does it stop itself before we have to? |
| 6 | **Human Authority** | When the stakes are high, does a human still get the final say? |

Each pillar has a full treatment under [`docs/pillars/`](docs/pillars/).

## What the reference implementation proves

The reference implementation is a runnable FastAPI control plane backed by Postgres, Redis, and OPA, with a separate kill-switch sidecar. It is a reference implementation for evaluation and contribution, not a conformance claim. Production use requires deployment-specific security review, hardening, and validation.

Latest findings against the standard: **79 probes, 77 pass, 1 fail, 1 inconclusive.**

- The one fail is probe 4.8 (F-1): deregistration is terminal by design, and ratification of that behavior is still owed.
- The one inconclusive result is probe 8.2 (slow-drip drift): inconclusive by design, not a missed detection.

Start with the [runtime evidence walkthrough](docs/evidence-walkthrough.md). It compares ALLOW and DENY decisions against observed tool effects and the matching audit exports, using a pinned synthetic scenario. It does not establish production readiness, full conformance, or independent verification. For a rollout decision, name the business owner who authorizes the action, the operator who can pause the workflow, and the evidence required to proceed. Verify that all in-scope calls are mediated, denied calls leave no side effects, and audit records can be reconciled. If those checks fail, pause or roll back the rollout rather than expanding scope. See the [adoption guide](ADOPTION.md).

## Run the gateway

From `implementations/acr-control-plane/` in a Git checkout. Docker Compose v2 is required. The credentials below are for an isolated local demo only.

```bash
git clone https://github.com/AdamDiStefanoAI/acr-standard.git
cd acr-standard/implementations/acr-control-plane
cp .env.example .env
# Local demo credentials only. Do not use these in production.
export OPERATOR_API_KEYS_JSON='{"dev-operator-key":{"subject":"dev-operator","roles":["agent_admin","approver","security_admin","auditor","killswitch_operator"]}}'
export SERVICE_OPERATOR_API_KEY=dev-operator-key
docker compose up --build
```

Migrations run automatically on startup. When the gateway is healthy:

```bash
curl http://localhost:8000/acr/health
# → {"status":"healthy","version":"1.1.0","env":"development"}

# Open the operator console
open http://localhost:8000/console
#   Operator API key:    dev-operator-key
#   Kill-switch secret:  killswitch_dev_secret_change_me
```

The health response `version` is configured runtime metadata (`settings.acr_version`), not the installed package version or a conformance declaration. The installed package version is separate: after installing, `acr --version` prints it. Full setup, troubleshooting, and the sample agent walkthrough live in the [implementation README](implementations/acr-control-plane/README.md).

Services:

| Service | Port | Purpose |
|---|---|---|
| `acr-gateway` | `8000` | Main control plane |
| `acr-killswitch` | `8443` | Independent containment service |
| `opa` | `8181` | Policy engine |
| `postgres` | `5432` | Persistent state |
| `redis` | `6379` | Cache, rate limits, coordination |

## Architecture

### The hot path

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (JWT)
    participant G as ACR Gateway
    participant R as Redis
    participant DB as Postgres
    participant O as OPA
    participant K as Kill-switch (sidecar)
    participant H as Human approver

    A->>G: POST /acr/evaluate {action, params}
    G->>G: [0] JWT subject == agent_id
    G->>R: [1] is_killed?  (~0.5ms)
    G->>R: [1b] containment tier?
    G->>DB: [2] agent active + lifecycle ok
    G->>R: [3] rate-limit bucket
    G->>O: [4] Rego evaluate
    O-->>G: allow / deny / modify / escalate
    G->>G: [5] PII filter on params
    alt escalate
        G->>DB: create approval request
        G->>H: signed webhook
        G-->>A: 202 APPROVAL_PENDING
    else allow / deny / modify
        G-->>A: 200 / 403
    end
    Note over G,DB: BackgroundTasks (non-blocking):<br/>persist telemetry → drift sample →<br/>recompute drift score every N calls
    Note over K: Kill writes go through<br/>independent service.<br/>Reads are Redis-direct.
```

Performance target: p95 decision latency below 200ms is a design target, not a measured guarantee. Under the normative standard (section 11), inability to durably record required events MUST prevent high-risk protected execution, use alternate durable failure recording if available, and transition affected action classes to their documented safe state if required evidence cannot be preserved. Asynchronous telemetry does not waive that gate.

### Components

```
                ┌─────────────────────────────────────────────────────────┐
                │                  ACR Control Plane                      │
                │                                                         │
   Agent ──JWT──▶│  FastAPI gateway  ──▶  OPA (Rego policies)             │
                │        │                                                │
                │        ├──▶ Postgres (agents, telemetry, approvals,     │
                │        │              drift baselines, policy releases) │
                │        │                                                │
                │        ├──▶ Redis (kill switch, rate limits, drift cache)│
                │        │                                                │
                │        └──▶ Background tasks (telemetry, drift, sweeps) │
                │                                                         │
                └─────────────────────────────────────────────────────────┘
                           │                              │
                           ▼                              ▼
                ┌──────────────────┐          ┌──────────────────────┐
                │ Kill-switch SVC  │          │   Human approvers    │
                │ (independent,    │          │ (HMAC-signed webhook │
                │  separate auth)  │          │  + operator console) │
                └──────────────────┘          └──────────────────────┘
```

### Design choices that matter

- **Fail-secure everywhere.** OPA down means deny. Redis down means deny. Unexpected exception means deny. Never silently allow.
- **The kill switch is a separate process.** Reads are Redis-direct for the hot path. Writes go through an independent service with its own secret. A compromised gateway cannot un-kill an agent.
- **Policy is versioned.** Rego policies support allow, deny, modify, and escalate outcomes and are managed through a Policy Studio draft, release, and activate lifecycle. MODIFY requires a policy-supplied transformed payload. It is not permission to execute the original request unchanged.
- **Drift baselines have governance.** Without it, a slowly misbehaving agent could re-baseline itself into normal. Governed baselines require proposal, approval, and activation by separate operators.
- **Asynchronous work does not waive evidence requirements.** The reference implementation uses background work for telemetry and drift. Deployments must validate the section 11 durable-evidence failure gate before claiming conformance. A latency target is not evidence that this gate is satisfied.
- **Weak secrets are rejected at startup.** Production environments refuse to boot with default JWT keys, weak kill-switch secrets, or missing executor HMAC keys.
- **Migrations are automatic.** Both Kubernetes and `docker compose` run `alembic upgrade head` before the gateway starts.

### Stack

- **Language:** Python 3.11+, FastAPI, async SQLAlchemy 2 + asyncpg, Pydantic v2
- **Stores:** PostgreSQL (monthly partitioned telemetry and drift tables, 90-day retention sweep), Redis 7
- **Policy engine:** Open Policy Agent (Rego), with a draft, release, and activate Policy Studio
- **Auth:** JWT for agents (algorithm allowlist), API keys and OIDC for operators, four RBAC roles (`agent_admin`, `security_admin`, `approver`, `auditor`)
- **Observability:** structlog JSON logs, OpenTelemetry OTLP traces and metrics, `/acr/metrics` Prometheus endpoint, evidence bundles with SHA-256 checksums and HMAC signature metadata
- **Deployment:** `docker compose` for local use, Kustomize for Kubernetes (HPAs, PDBs, NetworkPolicies, RBAC)
- **CI:** GitHub Actions with lint, test, and `pip-audit` security scanning

### The six pillars, in engineering terms

| # | Pillar | Module | Backed by |
|---|---|---|---|
| 1 | **Identity and Purpose Binding** | `pillar1_identity/` | JWT (HS256/RS256/ES256, algorithm-pinned), Postgres `agents` table, lifecycle state machine (`draft → active → deprecated → retired`), lineage chain, capability tags, heartbeat sweep loop |
| 2 | **Behavioral Policy Enforcement** | `pillar2_policy/` | OPA via pooled `httpx.AsyncClient`, exponential-backoff retry, circuit breaker (5 fails / 60s, fail-secure deny). Policies authored in Rego with a draft, release, and activate Studio lifecycle. |
| 3 | **Autonomy Drift Detection** | `pillar3_drift/` | Four signals: denial rate (0.35), call frequency (0.25), error rate (0.20), action diversity / Shannon entropy (0.20). Two-tier baselines: live ungoverned plus versioned governed (`candidate → approved → active`) with dual approval. |
| 4 | **Execution Observability** | `pillar4_observability/` | Structured telemetry event per request, correlation-ID indexed, OTLP and Prometheus exporters, evidence bundles with SHA-256 checksums and HMAC signature metadata via `/acr/evidence/{correlation_id}`. |
| 5 | **Self-Healing Containment** | `pillar5_containment/` | Four graduated tiers: Throttle (0.60), Restrict (0.75), Isolate (0.90), Kill (0.95). Kill writes go through an independent sidecar with its own `KILLSWITCH_SECRET`. |
| 6 | **Human Authority** | `pillar6_authority/` | Persisted approval requests with configurable SLA (default 240m), background expiry loop, HMAC-SHA256-signed webhooks with idempotency keys, break-glass override (security_admin only, mandatory reason, WARN-logged). |

### API surface (selected)

```
POST   /acr/evaluate                          # the hot path
POST   /acr/agents                            # register
GET    /acr/agents/discover?capability=...    # discovery
POST   /acr/agents/{id}/lifecycle             # state transitions
POST   /acr/agents/{id}/heartbeat             # health
GET    /acr/agents/{id}/lineage               # ancestor chain + children
POST   /acr/agents/{id}/token                 # issue short-lived JWT

GET    /acr/drift/{id}                        # current drift score
POST   /acr/drift/{id}/baseline/propose       # governed baseline workflow
POST   /acr/drift/{id}/baseline/{ver}/approve
POST   /acr/drift/{id}/baseline/{ver}/activate

GET    /acr/events/{correlation_id}           # decision chain replay
GET    /acr/evidence/{correlation_id}         # evidence bundle with checksums and signature metadata

POST   /acr/approvals/{id}/approve            # human authority
POST   /acr/approvals/{id}/override           # break-glass (WARN-logged)

GET    /acr/health  /acr/live  /acr/ready     # probes
GET    /acr/metrics                           # Prometheus text
```

Full OpenAPI is served at `/docs` and `/redoc` (operator-authenticated outside development).

### Repo layout

```
acr-standard/
├── docs/                            ← standard spec (the "why")
├── implementations/
│   └── acr-control-plane/           ← runnable reference implementation
│       ├── src/acr/
│       │   ├── pillar1_identity/    ← registry, lifecycle, lineage, JWT
│       │   ├── pillar2_policy/      ← OPA client, circuit breaker, output filter
│       │   ├── pillar3_drift/       ← signals, baselines, governance
│       │   ├── pillar4_observability/ ← telemetry, OTLP, evidence bundles
│       │   ├── pillar5_containment/ ← graduated tiers, kill switch
│       │   ├── pillar6_authority/   ← approvals, webhooks, override
│       │   ├── policy_studio/       ← draft → release → activate lifecycle
│       │   ├── gateway/             ← FastAPI router, middleware, executor
│       │   ├── operator_console/    ← read-only web UI
│       │   └── db/migrations/       ← Alembic (head: 0023)
│       ├── policies/                ← Rego policies + tests
│       ├── deploy/k8s/base/         ← Kustomize manifests
│       ├── tests/                   ← 600+ unit + integration tests
│       ├── docker-compose.yml
│       └── Dockerfile{,.killswitch}
└── README.md                         ← you are here
```

Where to look first if you are reading the code:

1. **`src/acr/main.py`**: application wiring, lifespan, background loops
2. **`src/acr/gateway/router.py`**: the `/acr/evaluate` hot path
3. **`src/acr/pillar2_policy/engine.py`**: the OPA client with retry and circuit breaker
4. **`src/acr/pillar5_containment/graduated.py`**: the four-tier containment ladder
5. **`policies/`**: the Rego policies that make the allow and deny calls

## For security and risk executives

Three forces are converging: regulators expect operational AI controls, not just paperwork; insurers are starting to ask whether you have runtime governance; and agents keep getting more autonomous, so the blast radius of one bad decision keeps growing.

What ACR gives you in practice:

- **A real off switch.** A single command, kept on a separate system from the agent itself, disables an agent globally. Even a compromised control plane cannot silently re-enable it.
- **Graduated containment, not just on/off.** Abnormal behavior throttles the agent, then restricts its tools, then escalates everything to a human, and only kills it as a last resort. Four tiers, no operator paged at 3am for the small stuff.
- **Decision evidence for review.** Structured events and exportable evidence bundles for mediated requests. Validate event coverage, signature verification, retention, and durable recording for the deployment in scope.
- **Human-in-the-loop, where it matters.** High-risk actions automatically pause and route to a named human approver with an SLA. If the human does not respond in time, the action auto-denies.
- **Drift detection on agent behavior, not just model accuracy.** The system baselines what normal looks like for each agent and raises a score when an agent starts using new tools, denying more often, or behaving more erratically than its baseline allows.
- **Compliance you can actually evidence.** A [NIST AI RMF mapping](docs/compliance/acr-nist-ai-rmf-mapping.md) supports control review. Detailed [ISO/IEC 42001](docs/compliance/acr-iso42001-mapping.md) and [SOC 2](docs/compliance/acr-soc2-mapping.md) mappings are planned. Neither mappings nor synthetic artifacts establish compliance or certification.

Evaluate it in 30 minutes: read this section, skim the [six pillars overview](docs), check the [NIST AI RMF mapping](docs/compliance/acr-nist-ai-rmf-mapping.md), and hand the engineering section above to your security architect. They can tell you in an afternoon whether it fits your stack.

New to the control flow? Read the [plain-language decision walkthrough](docs/decisions-explained.md) from guarded request through policy, filtering, approval, and evidence.

## Project status

- Reference modules and tests for the six pillars; not a full conformance claim
- Kubernetes manifests for evaluation; production hardening requires deployment-specific review
- Automated migrations (no manual `alembic upgrade head`)
- NIST AI RMF mapping; detailed ISO/IEC 42001 and SOC 2 mappings remain planned
- 600+ unit and integration tests, evidence-bundle integration tests
- Reference implementation v1.5.0 on PyPI; specification v1.3.0
- [Roadmap](./ROADMAP.md) · [Changelog](./CHANGELOG.md) · [Adoption guide](./ADOPTION.md)

## Compliance mappings

| Standard | Mapping |
|---|---|
| NIST AI RMF | [`docs/compliance/acr-nist-ai-rmf-mapping.md`](docs/compliance/acr-nist-ai-rmf-mapping.md) |
| ISO/IEC 42001 | [`docs/compliance/`](docs/compliance) |
| SOC 2 | [`docs/compliance/`](docs/compliance) |
| Threat model | [`docs/security/acr-strike-threat-model.md`](docs/security/acr-strike-threat-model.md) |

## Contributing

Start with the [coding contribution guide](CONTRIBUTING.md#code-contributions) for setup, tests, and the repository map. Use [GitHub Issues](https://github.com/AdamDiStefanoAI/acr-standard/issues) for questions, bugs, and design proposals. We welcome focused PRs. See [`CONTRIBUTING.md`](./CONTRIBUTING.md), [`GOVERNANCE.md`](./GOVERNANCE.md), and [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md). Security issues: [`SECURITY.md`](./SECURITY.md).

---

<div align="center">

## An open reference architecture for runtime AI governance

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=for-the-badge)](LICENSE)
[![Adopt ACR](https://img.shields.io/badge/Adopt-ACR-00d4ff.svg?style=for-the-badge)](./ADOPTION.md)
[![Star on GitHub](https://img.shields.io/github/stars/AdamDiStefanoAI/acr-standard?style=for-the-badge&logo=github)](https://github.com/AdamDiStefanoAI/acr-standard)

**[runtimecontrol.io/control-plane](https://runtimecontrol.io/control-plane)**

</div>

## Further reading

[Curated resources](docs/resources.md) links the normative standard and relevant integration and policy documentation. For separate PDF, repository specification, and software versions, see [document versions](docs/README.md#normative-source-and-document-versions).
