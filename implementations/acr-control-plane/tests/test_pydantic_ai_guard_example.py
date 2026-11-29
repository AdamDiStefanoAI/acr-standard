from __future__ import annotations

import runpy
from pathlib import Path

import pytest


@pytest.mark.parametrize("decision, count", [("allow", 1), ("deny", 0), ("escalate", 0)])
def test_guard_scenario(decision: str, count: int) -> None:
    pytest.importorskip("pydantic_ai")
    directory = Path(__file__).resolve().parents[1] / "examples"
    run_scenario = runpy.run_path(str(directory / "pydantic_ai_guard_example.py"))["run_scenario"]

    observed = run_scenario(decision)
    assert observed["decision"] == decision
    assert observed["tool_calls"] == count
    assert observed["result"] == (
        {"ticket_id": "TICKET-1", "status": "updated"} if decision == "allow" else None
    )
    assert observed["approval_request_id"] == (
        "synthetic-approval-1" if decision == "escalate" else None
    )
