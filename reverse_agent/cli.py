from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .core.audit import AuditLogger
from .core.identification import FileIdentificationError, FileIdentifier, FileIdentity, FileKind
from .core.ioc import IOCExtractor
from .core.router import AnalysisRoute, AnalysisRouter
from .core.strings import StringExtractor
from .core.workspace import Workspace
from .analyzers.apk import APKAnalyzer
from .analyzers.pe import PEAnalyzer


def _jsonable(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if hasattr(value, "value"):
        return value.value
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def identity_to_dict(identity: FileIdentity) -> dict[str, Any]:
    return _jsonable(asdict(identity))


def route_to_dict(route: AnalysisRoute) -> dict[str, Any]:
    return _jsonable(asdict(route))


def _print(data: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True))
        return
    for key, value in data.items():
        print(f"{key}: {value}")


def cmd_identify(args: argparse.Namespace) -> int:
    identity = FileIdentifier().identify(args.sample)
    _print(identity_to_dict(identity), args.json)
    return 0


def cmd_route(args: argparse.Namespace) -> int:
    identity = FileIdentifier().identify(args.sample)
    route = AnalysisRouter().route(identity)
    data = route_to_dict(route)
    data["sha256"] = identity.sha256
    _print(data, args.json)
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    # First identify without audit so we can derive sha256 workspace id.
    initial = FileIdentifier().identify(args.sample)
    workspace = Workspace.create(args.workspace, initial.sha256)
    audit = AuditLogger(workspace)
    audit.record({"type": "task_created", "user_intent": "static-analysis", "authorized_use_declared": True})
    identity = FileIdentifier(audit=audit).identify(args.sample)
    route = AnalysisRouter(audit=audit).route(identity)

    sample_bytes = Path(args.sample).read_bytes()
    strings = StringExtractor().extract(sample_bytes)
    text = "\n".join(item.value for item in strings)
    indicators = IOCExtractor().extract(text)

    strings_path = workspace.resolve_output_path("parsed/strings.json")
    iocs_path = workspace.resolve_output_path("parsed/iocs.json")
    strings_data = [_jsonable(asdict(item)) for item in strings]
    iocs_data = [_jsonable(asdict(item)) for item in indicators]
    strings_path.write_text(json.dumps(strings_data, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    iocs_path.write_text(json.dumps(iocs_data, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    audit.record({"type": "parsed_artifact_written", "artifact": "strings", "path": str(strings_path), "count": len(strings)})
    audit.record({"type": "parsed_artifact_written", "artifact": "iocs", "path": str(iocs_path), "count": len(indicators)})

    data = {
        "workspace": str(workspace.root),
        "identity": identity_to_dict(identity),
        "route": route_to_dict(route),
        "strings_count": len(strings),
        "iocs_count": len(indicators),
        "parsed": {
            "strings": str(strings_path),
            "iocs": str(iocs_path),
        },
    }
    if identity.kind == FileKind.PE:
        pe_analysis = PEAnalyzer().analyze(sample_bytes)
        pe_path = workspace.resolve_output_path("parsed/pe.json")
        pe_path.write_text(json.dumps(_jsonable(asdict(pe_analysis)), ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        audit.record({"type": "parsed_artifact_written", "artifact": "pe", "path": str(pe_path), "sections": len(pe_analysis.sections), "imports": len(pe_analysis.imports)})
        data["parsed"]["pe"] = str(pe_path)
    if identity.kind == FileKind.APK:
        apk_analysis = APKAnalyzer().analyze(sample_bytes)
        apk_path = workspace.resolve_output_path("parsed/apk.json")
        apk_path.write_text(json.dumps(_jsonable(asdict(apk_analysis)), ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        audit.record({"type": "parsed_artifact_written", "artifact": "apk", "path": str(apk_path), "components": len(apk_analysis.components), "findings": len(apk_analysis.findings)})
        data["parsed"]["apk"] = str(apk_path)
    _print(data, args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reverse-agent", description="ReverseOps Agent safe static-analysis CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_identify = sub.add_parser("identify", help="Identify a local sample without executing it")
    p_identify.add_argument("sample")
    p_identify.add_argument("--json", action="store_true")
    p_identify.set_defaults(func=cmd_identify)

    p_route = sub.add_parser("route", help="Identify and choose the MVP analyzer route")
    p_route.add_argument("sample")
    p_route.add_argument("--json", action="store_true")
    p_route.set_defaults(func=cmd_route)

    p_analyze = sub.add_parser("analyze", help="Create workspace, identify sample, and route it")
    p_analyze.add_argument("sample")
    p_analyze.add_argument("--workspace", default="workspace")
    p_analyze.add_argument("--json", action="store_true")
    p_analyze.set_defaults(func=cmd_analyze)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileIdentificationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
