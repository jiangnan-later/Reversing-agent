import json
import struct
import zipfile

from reverse_agent.core.audit import AuditLogger
from reverse_agent.core.identification import FileIdentifier, FileKind
from reverse_agent.core.router import AnalysisRouter
from reverse_agent.core.workspace import Workspace


def write_minimal_pe(path):
    data = bytearray(256)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x014C)
    path.write_bytes(data)


def test_routes_apk_to_apk_analyzer(tmp_path):
    sample = tmp_path / "app.apk"
    with zipfile.ZipFile(sample, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
    identity = FileIdentifier().identify(sample)

    route = AnalysisRouter().route(identity)

    assert route.kind == FileKind.APK
    assert route.analyzer == "apk"


def test_routes_pe_to_pe_analyzer(tmp_path):
    sample = tmp_path / "sample.exe"
    write_minimal_pe(sample)
    identity = FileIdentifier().identify(sample)

    route = AnalysisRouter().route(identity)

    assert route.kind == FileKind.PE
    assert route.analyzer == "pe"


def test_unknown_has_no_analyzer(tmp_path):
    sample = tmp_path / "note.txt"
    sample.write_text("hello", encoding="utf-8")
    identity = FileIdentifier().identify(sample)

    route = AnalysisRouter().route(identity)

    assert route.kind == FileKind.UNKNOWN
    assert route.analyzer is None


def test_identify_and_route_records_audit_events(tmp_path):
    sample = tmp_path / "sample.exe"
    write_minimal_pe(sample)
    ws = Workspace.create(tmp_path / "workspace", "e" * 64)
    audit = AuditLogger(ws)

    identity = FileIdentifier(audit=audit).identify(sample)
    route = AnalysisRouter(audit=audit).route(identity)

    assert route.analyzer == "pe"
    events = [json.loads(line) for line in (ws.root / "audit" / "events.jsonl").read_text().splitlines()]
    assert any(e["type"] == "file_identified" and e["kind"] == "pe" for e in events)
    assert any(e["type"] == "route_selected" and e["analyzer"] == "pe" for e in events)
