import json

import pytest

from reverse_agent.core.audit import AuditLogger
from reverse_agent.core.policy import PolicyEngine
from reverse_agent.core.tool_runner import ToolRunner, ToolRunnerError
from reverse_agent.core.workspace import Workspace


def test_m0_safety_primitives_work_together(tmp_path):
    ws = Workspace.create(tmp_path, "d" * 64)
    audit = AuditLogger(ws)
    runner = ToolRunner(ws, PolicyEngine(), audit, allowlist={"python3": [["--version"]]})

    with pytest.raises(ToolRunnerError):
        runner.run(["python3", "--version"], operation="execute_sample")

    ok = runner.run(["python3", "--version"], operation="run_static_tool")
    assert ok.exit_code == 0

    events = [json.loads(line) for line in (ws.root / "audit" / "events.jsonl").read_text().splitlines()]
    event_types = [e["type"] for e in events]
    assert "policy_decision" in event_types
    assert "tool_invoked" in event_types
    assert "tool_finished" in event_types
