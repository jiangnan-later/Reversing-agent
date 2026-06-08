import json

from reverse_agent.core.audit import AuditLogger
from reverse_agent.core.workspace import Workspace


def test_audit_logger_appends_jsonl_with_timestamp(tmp_path):
    ws = Workspace.create(tmp_path, "b" * 64)
    logger = AuditLogger(ws)

    logger.record({"type": "task_created", "task_id": "t1"})
    logger.record({"type": "policy_decision", "operation": "execute_sample", "decision": "deny"})

    lines = (ws.root / "audit" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    second = json.loads(lines[1])
    assert first["type"] == "task_created"
    assert "ts" in first
    assert second["decision"] == "deny"
