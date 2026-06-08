# ReverseOps Agent M4 APK Analyzer Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Add a safe APK Analyzer MVP that parses APK ZIP structure and text AndroidManifest metadata, then integrates with CLI `analyze` as `parsed/apk.json`.

**Architecture:** Add `reverse_agent/analyzers/apk.py` as an isolated pure-Python analyzer. The analyzer receives APK bytes and returns dataclasses. CLI calls it only when `identity.kind == apk`. M4 never executes APKs and never calls external tools such as apktool, jadx, aapt, adb, Frida, or objection.

**Tech Stack:** Python 3.10 stdlib only: dataclasses, zipfile, xml.etree.ElementTree, json, pathlib.

---

## Task 1: APK container inventory

**Objective:** Enumerate APK ZIP entries into dex files, native libraries, assets, resources, and signature files.

**Files:**
- Test: `tests/test_apk_analyzer.py`
- Create: `reverse_agent/analyzers/apk.py`

**TDD:** Create a synthetic APK with `classes.dex`, `lib/arm64-v8a/libx.so`, `assets/config.json`, `res/layout/main.xml`, and `META-INF/CERT.RSA`; watch test fail; implement inventory.

## Task 2: Text AndroidManifest metadata parser

**Objective:** Parse text XML manifest for package, version, SDK, permissions, application flags, and components.

**Files:**
- Test: `tests/test_apk_analyzer.py`
- Modify: `reverse_agent/analyzers/apk.py`

**TDD:** Add manifest fixture with permissions, activity/service/receiver/provider, exported flags; watch fail; implement with ElementTree.

## Task 3: APK findings

**Objective:** Generate conservative findings for debuggable, allowBackup, cleartext traffic, and exported component without permission.

**Files:**
- Test: `tests/test_apk_findings.py`
- Modify: `reverse_agent/analyzers/apk.py`

**TDD:** Add test with risky manifest attributes; watch fail; implement finding generation.

## Task 4: Binary manifest graceful degradation

**Objective:** Detect non-text AndroidManifest.xml and return warning rather than crashing.

**Files:**
- Test: `tests/test_apk_analyzer.py`
- Modify: `reverse_agent/analyzers/apk.py`

**TDD:** Add APK with binary-looking manifest bytes; watch fail; implement warning.

## Task 5: CLI analyze APK integration

**Objective:** When `identity.kind == apk`, write `parsed/apk.json` and include it in CLI JSON output.

**Files:**
- Test: `tests/test_cli_apk.py`
- Modify: `reverse_agent/cli.py`

**TDD:** Add CLI test first; watch fail; implement.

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
