import json
import struct
import subprocess
import sys
import zipfile


def test_cli_identify_outputs_json_for_apk(tmp_path):
    sample = tmp_path / "app.apk"
    with zipfile.ZipFile(sample, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")

    proc = subprocess.run(
        [sys.executable, "-m", "reverse_agent.cli", "identify", str(sample), "--json"],
        cwd="/root/reverse-agent-design",
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["kind"] == "apk"
    assert data["sha256"]


def test_cli_route_outputs_analyzer_for_pe(tmp_path):
    sample = tmp_path / "sample.exe"
    data = bytearray(256)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x8664)
    sample.write_bytes(data)

    proc = subprocess.run(
        [sys.executable, "-m", "reverse_agent.cli", "route", str(sample), "--json"],
        cwd="/root/reverse-agent-design",
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["kind"] == "pe"
    assert data["analyzer"] == "pe"


def test_cli_analyze_creates_workspace_and_audit(tmp_path):
    sample = tmp_path / "note.txt"
    sample.write_text("hello", encoding="utf-8")
    workspace_base = tmp_path / "workspace"

    proc = subprocess.run(
        [sys.executable, "-m", "reverse_agent.cli", "analyze", str(sample), "--workspace", str(workspace_base), "--json"],
        cwd="/root/reverse-agent-design",
        text=True,
        capture_output=True,
        check=False,
    )

    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["identity"]["kind"] == "unknown"
    audit_path = workspace_base / data["identity"]["sha256"] / "audit" / "events.jsonl"
    assert audit_path.exists()
    events = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert any(e["type"] == "file_identified" for e in events)
    assert any(e["type"] == "route_selected" for e in events)
