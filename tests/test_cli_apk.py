import json
import subprocess
import sys

from tests.test_apk_analyzer import build_apk


def test_cli_analyze_apk_writes_apk_json(tmp_path):
    sample = tmp_path / "app.apk"
    build_apk(sample)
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
    assert data["identity"]["kind"] == "apk"
    assert "apk" in data["parsed"]
    apk_path = workspace / data["identity"]["sha256"] / "parsed" / "apk.json"
    assert apk_path.exists()
    apk = json.loads(apk_path.read_text())
    assert apk["package"] == "com.example.demo"
    assert apk["permissions"] == ["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"]
    assert apk["dex_files"] == ["classes.dex", "classes2.dex"]
    assert apk["findings"]


def test_cli_analyze_non_apk_does_not_write_apk_json(tmp_path):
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
    assert "apk" not in data["parsed"]
    assert not (workspace / data["identity"]["sha256"] / "parsed" / "apk.json").exists()
