from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from .audit import AuditLogger
from .policy import Decision, PolicyEngine
from .workspace import Workspace


class ToolRunnerError(RuntimeError):
    pass


@dataclass(frozen=True)
class ToolResult:
    argv: list[str]
    exit_code: int
    stdout_path: Path
    stderr_path: Path
    duration_ms: int


class ToolRunner:
    def __init__(self, workspace: Workspace, policy: PolicyEngine, audit: AuditLogger, allowlist: dict[str, list[list[str]]] | None = None):
        self.workspace = workspace
        self.policy = policy
        self.audit = audit
        self.allowlist = allowlist or {}

    def run(self, argv: Sequence[str], operation: str, timeout_sec: int = 30) -> ToolResult:
        if isinstance(argv, str) or not isinstance(argv, Sequence):
            raise ToolRunnerError("argv must be a sequence of strings, not a shell command string")
        argv = list(argv)
        if not argv or not all(isinstance(part, str) and part for part in argv):
            raise ToolRunnerError("argv must contain non-empty strings")

        decision = self.policy.decide(operation)
        self.audit.record({"type": "policy_decision", "operation": operation, "decision": decision.decision.value, "reason": decision.reason})
        if decision.decision != Decision.ALLOW:
            raise ToolRunnerError(decision.reason)

        tool = argv[0]
        args = argv[1:]
        if tool not in self.allowlist:
            raise ToolRunnerError(f"tool not allowlisted: {tool}")
        if args not in self.allowlist[tool]:
            raise ToolRunnerError(f"arguments not allowlisted for {tool}: {args}")

        safe_tool = tool.replace("/", "_")
        stdout_path = self.workspace.resolve_output_path(f"raw/{safe_tool}.stdout")
        stderr_path = self.workspace.resolve_output_path(f"raw/{safe_tool}.stderr")
        self.audit.record({"type": "tool_invoked", "tool": tool, "argv": argv, "cwd": str(self.workspace.root), "timeout_sec": timeout_sec})
        start = time.monotonic()
        try:
            proc = subprocess.run(argv, cwd=self.workspace.root, text=True, capture_output=True, timeout=timeout_sec, check=False)
        except subprocess.TimeoutExpired as exc:
            duration_ms = int((time.monotonic() - start) * 1000)
            stdout_path.write_text(exc.stdout or "", encoding="utf-8", errors="replace")
            stderr_path.write_text(exc.stderr or "", encoding="utf-8", errors="replace")
            self.audit.record({"type": "degraded", "component": tool, "reason": "timeout", "duration_ms": duration_ms})
            raise ToolRunnerError(f"tool timed out: {tool}") from exc

        duration_ms = int((time.monotonic() - start) * 1000)
        stdout_path.write_text(proc.stdout, encoding="utf-8", errors="replace")
        stderr_path.write_text(proc.stderr, encoding="utf-8", errors="replace")
        self.audit.record({"type": "tool_finished", "tool": tool, "exit_code": proc.returncode, "duration_ms": duration_ms, "stdout": str(stdout_path), "stderr": str(stderr_path)})
        return ToolResult(argv=argv, exit_code=proc.returncode, stdout_path=stdout_path, stderr_path=stderr_path, duration_ms=duration_ms)
