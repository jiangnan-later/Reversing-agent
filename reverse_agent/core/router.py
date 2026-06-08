from __future__ import annotations

from dataclasses import dataclass

from .audit import AuditLogger
from .identification import FileIdentity, FileKind


@dataclass(frozen=True)
class AnalysisRoute:
    kind: FileKind
    analyzer: str | None
    reason: str


class AnalysisRouter:
    """Route identified files to safe analyzer keys.

    Router only selects analyzer names. It does not execute analyzers or tools.
    """

    def __init__(self, audit: AuditLogger | None = None):
        self.audit = audit

    def route(self, identity: FileIdentity) -> AnalysisRoute:
        if identity.kind == FileKind.APK:
            route = AnalysisRoute(identity.kind, "apk", "APK package detected by ZIP manifest entry")
        elif identity.kind == FileKind.PE:
            route = AnalysisRoute(identity.kind, "pe", "PE signature detected")
        elif identity.kind == FileKind.ZIP:
            route = AnalysisRoute(identity.kind, None, "ZIP archive is not an APK; no MVP analyzer")
        else:
            route = AnalysisRoute(identity.kind, None, "Unknown file type; no analyzer selected")

        if self.audit:
            self.audit.record({
                "type": "route_selected",
                "kind": route.kind.value,
                "analyzer": route.analyzer,
                "reason": route.reason,
                "sha256": identity.sha256,
            })
        return route
