from __future__ import annotations

import runpy
from pathlib import Path

import pytest


@pytest.mark.parametrize("decision, count", [("allow", 1), ("deny", 0), ("escalate", 0)])
def test_guard_scenario(decision: str, count: int) -> None:
    pytest.importorskip("llama_index.core")
    directory = Path(__file__).resolve().parents[1] / "examples"
    run_scenario = runpy.run_path(str(directory / "llamaindex_guard_example.py"))["run_scenario"]

    observed = run_scenario(decision)
    assert observed["decision"] == decision
    assert observed["tool_calls"] == count
    assert observed["result"] == (
        {"order_id": "ORDER-1", "status": "pending"} if decision == "allow" else None
    )
    assert observed["approval_request_id"] == (
        "synthetic-approval-1" if decision == "escalate" else None
    )
