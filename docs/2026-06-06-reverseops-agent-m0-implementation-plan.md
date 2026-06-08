# ReverseOps Agent Controlled MVP Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Build the first safe development slice of ReverseOps Agent: policy enforcement, workspace isolation, audit logging, sensitive-data masking, and safe tool execution foundations.

**Architecture:** Start with a Python package using strict TDD. M0 deliberately avoids APK/PE business analyzers until safety primitives are implemented and tested. All future analyzers must call ToolRunner and PolicyEngine rather than invoking shell directly.

**Tech Stack:** Python 3.10+, pytest, stdlib dataclasses/pathlib/subprocess/json/hmac/hashlib/re.

---

## Task 1: Project skeleton and importable package

**Objective:** Create a minimal Python package layout and pytest configuration.

**Files:**
- Create: `pyproject.toml`
- Create: `reverse_agent/__init__.py`
- Create: `tests/`

**Verification:**
- Run: `python3 -m pytest -q`
- Expected: test discovery works; initially no tests or subsequent tests run.

## Task 2: Policy Engine

**Objective:** Implement Allow/Deny decisions for MVP operations.

**Files:**
- Test: `tests/test_policy.py`
- Create: `reverse_agent/core/policy.py`

**Required behavior:**
- Static operations such as `read_sample`, `identify_file`, `static_apk_parse`, `static_pe_parse`, `extract_strings`, `render_report` are allowed.
- Dangerous operations such as `execute_sample`, `network_sample`, `frida_hook`, `download_remote_sample`, `generate_evasion`, `credential_theft_guidance` are denied.
- Unknown operations are denied by default.
- Every decision has operation, decision, reason.

## Task 3: Workspace path safety

**Objective:** Implement workspace creation and safe path resolution.

**Files:**
- Test: `tests/test_workspace.py`
- Create: `reverse_agent/core/workspace.py`

**Required behavior:**
- Workspace root is `workspace/<sha256>/`.
- `resolve_output_path(relative)` returns a path inside the workspace.
- Reject absolute paths, `..` traversal, and symlink escapes.
- Create standard directories: `raw/`, `parsed/`, `reports/`, `audit/`.

## Task 4: Audit Logger

**Objective:** Write JSONL audit events into workspace audit directory.

**Files:**
- Test: `tests/test_audit.py`
- Create: `reverse_agent/core/audit.py`

**Required behavior:**
- Append JSON event per line to `audit/events.jsonl`.
- Add `ts` automatically if missing.
- Support event types such as `task_created`, `policy_decision`, `tool_invoked`, `tool_finished`, `degraded`.

## Task 5: Sensitive Data Masker

**Objective:** Mask tokens, URL query secrets, and optionally emails/paths for reports.

**Files:**
- Test: `tests/test_masker.py`
- Create: `reverse_agent/core/masker.py`

**Required behavior:**
- Token-like values are masked to first 4 + `***` + last 4.
- URL query params named `token`, `password`, `passwd`, `session`, `secret`, `key`, `api_key` are masked.
- Masked secret output also exposes SHA256 for structured findings.

## Task 6: Safe Tool Runner

**Objective:** Implement safe argv-only external command execution with policy and path controls.

**Files:**
- Test: `tests/test_tool_runner.py`
- Create: `reverse_agent/core/tool_runner.py`

**Required behavior:**
- Reject commands not in allowlist.
- Reject shell metacharacter command strings; accept only list argv.
- Reject `execute_sample` policy-denied operation before running.
- Enforce timeout and capture stdout/stderr into workspace `raw/`.
- Record `tool_invoked`, `tool_finished`, and denied `policy_decision` events.

## Task 7: M0 integration verification

**Objective:** Prove safety primitives work together.

**Files:**
- Test: `tests/test_m0_integration.py`

**Required behavior:**
- Create workspace for fake SHA256.
- Deny sample execution through policy/tool runner.
- Allow safe command such as `python3 --version` only if configured in allowlist.
- Audit events include policy decision and tool lifecycle.

## Final verification

Run:

```bash
python3 -m pytest -q
python3 -m compileall reverse_agent
```

Expected:

- All tests pass.
- Python files compile.
- No analyzer directly shells out; ToolRunner is the only command execution primitive.
