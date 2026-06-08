import json

import pytest

from reverse_agent.core.audit import AuditLogger
from reverse_agent.core.policy import PolicyEngine
from reverse_agent.core.tool_runner import ToolRunner, ToolRunnerError
from reverse_agent.core.workspace import Workspace


def make_runner(tmp_path, allowlist=None):
    ws = Workspace.create(tmp_path, "c" * 64)
    return ToolRunner(
        workspace=ws,
        policy=PolicyEngine(),
        audit=AuditLogger(ws),
        allowlist=allowlist or {"python3": [["--version"]]},
    ), ws


def read_events(ws):
    return [json.loads(line) for line in (ws.root / "audit" / "events.jsonl").read_text().splitlines()]


def test_rejects_non_list_argv(tmp_path):
    runner, _ = make_runner(tmp_path)
    with pytest.raises(ToolRunnerError):
        runner.run("python3 --version", operation="run_static_tool")


def test_rejects_command_not_in_allowlist(tmp_path):
    runner, _ = make_runner(tmp_path)
    with pytest.raises(ToolRunnerError):
        runner.run(["sh", "-c", "echo unsafe"], operation="run_static_tool")


def test_rejects_policy_denied_operation_before_running(tmp_path):
    runner, ws = make_runner(tmp_path)
    with pytest.raises(ToolRunnerError):
        runner.run(["python3", "--version"], operation="execute_sample")
    events = read_events(ws)
    assert any(e["type"] == "policy_decision" and e["decision"] == "deny" for e in events)
    assert not any(e["type"] == "tool_invoked" for e in events)


def test_runs_allowed_argv_and_records_outputs(tmp_path):
    runner, ws = make_runner(tmp_path)
    result = runner.run(["python3", "--version"], operation="run_static_tool", timeout_sec=5)
    assert result.exit_code == 0
    assert result.stdout_path.exists()
    assert result.stderr_path.exists()
    events = read_events(ws)
    assert any(e["type"] == "tool_invoked" for e in events)
    assert any(e["type"] == "tool_finished" and e["exit_code"] == 0 for e in events)
