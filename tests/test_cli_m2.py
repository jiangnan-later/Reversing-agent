import json
import subprocess
import sys


def test_cli_analyze_extracts_strings_and_iocs(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b"hello-world\x00"
        b"https://api.example.com/login?token=abcdef1234567890\x00"
        + "WideText".encode("utf-16le")
    )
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
    assert data["strings_count"] >= 3
    assert data["iocs_count"] >= 1
    ws = workspace / data["identity"]["sha256"]
    strings_path = ws / "parsed" / "strings.json"
    iocs_path = ws / "parsed" / "iocs.json"
    assert strings_path.exists()
    assert iocs_path.exists()
    rendered = iocs_path.read_text(encoding="utf-8")
    assert "abcdef1234567890" not in rendered
    assert "abcd***7890" in rendered
