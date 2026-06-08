from __future__ import annotations

import io
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass


ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID = f"{{{ANDROID_NS}}}"


@dataclass(frozen=True)
class APKComponent:
    type: str
    name: str
    exported: bool | None
    permission: str | None


@dataclass(frozen=True)
class APKFinding:
    severity: str
    title: str
    evidence: str
    recommendation: str


@dataclass(frozen=True)
class APKAnalysis:
    package: str | None
    version_name: str | None
    version_code: str | None
    min_sdk: str | None
    target_sdk: str | None
    permissions: list[str]
    components: list[APKComponent]
    debuggable: bool | None
    allow_backup: bool | None
    uses_cleartext_traffic: bool | None
    network_security_config: str | None
    dex_files: list[str]
    native_libraries: list[str]
    asset_files: list[str]
    resource_files: list[str]
    signature_files: list[str]
    findings: list[APKFinding]
    warnings: list[str]
    binary_manifest: bool = False


class APKAnalyzer:
    def analyze(self, data: bytes) -> APKAnalysis:
        warnings: list[str] = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = sorted(zf.namelist())
            manifest_bytes = zf.read("AndroidManifest.xml") if "AndroidManifest.xml" in names else b""

        analysis = APKAnalysis(
            package=None,
            version_name=None,
            version_code=None,
            min_sdk=None,
            target_sdk=None,
            permissions=[],
            components=[],
            debuggable=None,
            allow_backup=None,
            uses_cleartext_traffic=None,
            network_security_config=None,
            dex_files=[name for name in names if name.endswith(".dex") and "/" not in name],
            native_libraries=[name for name in names if name.startswith("lib/") and name.endswith(".so")],
            asset_files=[name for name in names if name.startswith("assets/") and not name.endswith("/")],
            resource_files=[name for name in names if name.startswith("res/") and not name.endswith("/")],
            signature_files=[name for name in names if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))],
            findings=[],
            warnings=warnings,
            binary_manifest=False,
        )
        if manifest_bytes:
            analysis = self._parse_manifest(manifest_bytes, analysis, warnings)
        else:
            warnings.append("AndroidManifest.xml not found")
        findings = self._findings(analysis)
        return self._replace(analysis, findings=findings)

    def _parse_manifest(self, manifest: bytes, analysis: APKAnalysis, warnings: list[str]) -> APKAnalysis:
        stripped = manifest.lstrip()
        if not stripped.startswith(b"<"):
            warnings.append("binary AndroidManifest.xml parsing is not implemented in M4")
            return self._replace(analysis, binary_manifest=True)
        try:
            root = ET.fromstring(manifest.decode("utf-8", errors="replace"))
        except ET.ParseError as exc:
            warnings.append(f"AndroidManifest.xml parse error: {exc}")
            return analysis

        uses_sdk = root.find("uses-sdk")
        application = root.find("application")
        components: list[APKComponent] = []
        if application is not None:
            for tag in ("activity", "service", "receiver", "provider"):
                for node in application.findall(tag):
                    components.append(APKComponent(
                        type=tag,
                        name=self._attr(node, "name") or "",
                        exported=self._bool_attr(node, "exported"),
                        permission=self._attr(node, "permission"),
                    ))

        return self._replace(
            analysis,
            package=root.get("package"),
            version_code=self._attr(root, "versionCode"),
            version_name=self._attr(root, "versionName"),
            min_sdk=self._attr(uses_sdk, "minSdkVersion") if uses_sdk is not None else None,
            target_sdk=self._attr(uses_sdk, "targetSdkVersion") if uses_sdk is not None else None,
            permissions=[self._attr(node, "name") or "" for node in root.findall("uses-permission") if self._attr(node, "name")],
            components=components,
            debuggable=self._bool_attr(application, "debuggable") if application is not None else None,
            allow_backup=self._bool_attr(application, "allowBackup") if application is not None else None,
            uses_cleartext_traffic=self._bool_attr(application, "usesCleartextTraffic") if application is not None else None,
            network_security_config=self._attr(application, "networkSecurityConfig") if application is not None else None,
        )

    def _findings(self, analysis: APKAnalysis) -> list[APKFinding]:
        findings: list[APKFinding] = []
        if analysis.debuggable is True:
            findings.append(APKFinding("Medium", "Application is debuggable", "android:debuggable=true", "Disable debuggable in release builds."))
        if analysis.allow_backup is True:
            findings.append(APKFinding("Low", "Application allows backup", "android:allowBackup=true", "Disable backup for sensitive apps or define explicit backup rules."))
        if analysis.uses_cleartext_traffic is True:
            findings.append(APKFinding("Medium", "Cleartext traffic is allowed", "android:usesCleartextTraffic=true", "Prefer HTTPS-only transport and strict network security config."))
        for component in analysis.components:
            if component.exported is True and not component.permission:
                findings.append(APKFinding("Medium", "Exported component without permission", f"{component.type} {component.name} exported=true", "Confirm the component must be exported and protect it with a permission if needed."))
        return findings

    def _attr(self, node: ET.Element | None, name: str) -> str | None:
        if node is None:
            return None
        return node.get(f"{ANDROID}{name}") or node.get(name)

    def _bool_attr(self, node: ET.Element | None, name: str) -> bool | None:
        value = self._attr(node, name)
        if value is None:
            return None
        return value.lower() == "true"

    def _replace(self, analysis: APKAnalysis, **changes) -> APKAnalysis:
        data = analysis.__dict__.copy()
        data.update(changes)
        return APKAnalysis(**data)
