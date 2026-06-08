# ReverseOps Agent M3 PE Analyzer Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Add a safe, pure-Python PE Analyzer MVP that parses PE headers, sections, entropy, and basic imports without executing samples or invoking external tools.

**Architecture:** Add `reverse_agent/analyzers/pe.py` as an isolated parser that accepts bytes and returns dataclasses. CLI `analyze` calls PEAnalyzer only when M1 identity kind is `pe`, then writes `parsed/pe.json` in the existing workspace. All parsing must be bounds-checked and degrade with warnings for malformed inputs.

**Tech Stack:** Python 3.10 stdlib only: dataclasses, struct, math, json, pathlib.

---

## Task 1: PE header and optional header parser

**Objective:** Parse DOS header, PE signature, COFF header, machine, timestamp, characteristics, optional header magic, image base, entry point, subsystem.

**Files:**
- Test: `tests/test_pe_analyzer.py`
- Create: `reverse_agent/analyzers/__init__.py`
- Create: `reverse_agent/analyzers/pe.py`

**TDD:** Write tests for minimal PE32+ and malformed MZ/no-PE signature first, watch fail, then implement.

## Task 2: Section table and entropy

**Objective:** Parse section entries and compute entropy for raw section data.

**Files:**
- Test: `tests/test_pe_analyzer.py`
- Modify: `reverse_agent/analyzers/pe.py`

**TDD:** Add test for `.text` and `.data` sections with known entropy characteristics, watch fail, implement.

## Task 3: RVA to file offset mapping

**Objective:** Implement section-based RVA mapping for later import parsing.

**Files:**
- Test: `tests/test_pe_analyzer.py`
- Modify: `reverse_agent/analyzers/pe.py`

**TDD:** Add tests mapping valid RVA and returning `None` for unmapped RVA.

## Task 4: Basic Import Directory parsing

**Objective:** Parse common IMAGE_IMPORT_DESCRIPTOR table and import-by-name thunks.

**Files:**
- Test: `tests/test_pe_analyzer_imports.py`
- Modify: `reverse_agent/analyzers/pe.py`

**TDD:** Build a synthetic PE fixture with one DLL and one imported function, watch test fail, implement.

## Task 5: CLI analyze PE integration

**Objective:** When `identity.kind == pe`, write `parsed/pe.json` and include `pe` path in JSON output.

**Files:**
- Test: `tests/test_cli_pe.py`
- Modify: `reverse_agent/cli.py`

**TDD:** Add CLI test first, watch fail, implement.

## Task 6: Final verification

Run:

```bash
python3 -m pytest -q
python3 -m compileall reverse_agent
python3 - <<'PY'
from pathlib import Path
for p in Path('reverse_agent').rglob('*.py'):
    text=p.read_text(encoding='utf-8')
    if 'shell=True' in text or 'os.system' in text:
        raise SystemExit(f'unsafe shell pattern in {p}')
print('security scan: no shell=True/os.system patterns')
PY
```

Expected: all tests pass, compileall succeeds, no unsafe shell patterns.
