import json
import subprocess
import sys

from tests.test_pe_analyzer_imports import build_pe64_with_import


def test_cli_analyze_pe_writes_pe_json(tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(build_pe64_with_import())
    workspace = tmp_path / "workspace"

    proc = subprocess.run(
        [sys.executable, "-m", "reverse_agent.cli", "analyze", str(sample), "--workspace", str(workspace), "--json"],
        cwd="/root/reverse-agent-design",
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["identity"]["kind"] == "pe"
    assert "pe" in data["parsed"]
    pe_path = workspace / data["identity"]["sha256"] / "parsed" / "pe.json"
    assert pe_path.exists()
    pe = json.loads(pe_path.read_text())
    assert pe["machine"] == "x64"
    assert pe["imports"][0]["dll"] == "KERNEL32.dll"
    assert pe["imports"][0]["functions"] == ["CreateFileA"]


def test_cli_analyze_non_pe_does_not_write_pe_json(tmp_path):
    sample = tmp_path / "note.txt"
    sample.write_text("hello", encoding="utf-8")
    workspace = tmp_path / "workspace"

    proc = subprocess.run(
        [sys.executable, "-m", "reverse_agent.cli", "analyze", str(sample), "--workspace", str(workspace), "--json"],
        cwd="/root/reverse-agent-design",
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["identity"]["kind"] == "unknown"
    assert "pe" not in data["parsed"]
    assert not (workspace / data["identity"]["sha256"] / "parsed" / "pe.json").exists()
