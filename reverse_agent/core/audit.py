from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .workspace import Workspace


class AuditLogger:
    def __init__(self, workspace: Workspace):
        self.workspace = workspace
        self.path = workspace.resolve_output_path("audit/events.jsonl")
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: dict[str, Any]) -> None:
        data = dict(event)
        data.setdefault("ts", datetime.now(timezone.utc).isoformat())
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n")
