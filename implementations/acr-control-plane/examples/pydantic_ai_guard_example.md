# Guard a Pydantic AI tool with an ACR session

This example wraps a synthetic `update_ticket` callable with `guard_tool`
before creating a real Pydantic AI tool with
[the framework's function-tool API](https://pydantic.dev/docs/ai/tools-toolsets/tools/#registering-via-agent-argument).
The SDK sends decisions through `httpx.MockTransport`. The process
does not start a model, contact a service, or use credentials.

From `implementations/acr-control-plane` in a fresh Python 3.11 or 3.12 environment:

```bash
python -m pip install -e ".[dev]" -r examples/pydantic_ai_guard_example_requirements.txt
python examples/pydantic_ai_guard_example.py
python -m pytest tests/test_pydantic_ai_guard_example.py -q
```

Verified with Python 3.12 and `pydantic-ai-slim==2.77.0`.
The three JSON records summarize these outcomes:

| Decision | Tool calls | Result |
| --- | ---: | --- |
| `allow` | 1 | `{"ticket_id": "TICKET-1", "status": "updated"}` |
| `deny` | 0 | No result |
| `escalate` | 0 | No result. The synthetic approval ID is `synthetic-approval-1`. |

Only the guarded callable is exposed to the framework. The simulated decisions
illustrate where the check belongs. A local wrapper alone cannot enforce a
bypass-resistant production boundary. When deploying, put real side effects
behind an executor that enforces policy independently of the model process.
