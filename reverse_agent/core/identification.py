from __future__ import annotations

import hashlib
import struct
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .audit import AuditLogger


class FileKind(str, Enum):
    APK = "apk"
    PE = "pe"
    ZIP = "zip"
    UNKNOWN = "unknown"


class FileIdentificationError(ValueError):
    pass


@dataclass(frozen=True)
class FileIdentity:
    path: Path
    sha256: str
    sha1: str
    md5: str
    size: int
    kind: FileKind
    mime_hint: str
    architecture: str | None = None


class FileIdentifier:
    """Safe file identification using local reads only.

    This class never executes samples and never extracts archive contents.
    """

    ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
    MACHINE_ARCH = {
        0x014C: "x86",
        0x8664: "x64",
        0xAA64: "arm64",
    }

    def __init__(self, audit: AuditLogger | None = None):
        self.audit = audit

    def identify(self, path: str | Path) -> FileIdentity:
        sample = Path(path)
        if not sample.exists():
            raise FileIdentificationError(f"sample does not exist: {sample}")
        if not sample.is_file():
            raise FileIdentificationError(f"sample is not a regular file: {sample}")

        data = sample.read_bytes()
        size = len(data)
        sha256 = hashlib.sha256(data).hexdigest()
        sha1 = hashlib.sha1(data).hexdigest()
        md5 = hashlib.md5(data).hexdigest()

        kind = FileKind.UNKNOWN
        mime_hint = "application/octet-stream"
        architecture: str | None = None

        pe_arch = self._detect_pe(data)
        if pe_arch is not None:
            kind = FileKind.PE
            mime_hint = "application/vnd.microsoft.portable-executable"
            architecture = pe_arch
        elif self._looks_like_zip(data):
            if self._zip_has_android_manifest(sample):
                kind = FileKind.APK
                mime_hint = "application/vnd.android.package-archive"
            else:
                kind = FileKind.ZIP
                mime_hint = "application/zip"

        identity = FileIdentity(
            path=sample.resolve(),
            sha256=sha256,
            sha1=sha1,
            md5=md5,
            size=size,
            kind=kind,
            mime_hint=mime_hint,
            architecture=architecture,
        )
        if self.audit:
            self.audit.record({
                "type": "file_identified",
                "path": str(identity.path),
                "sha256": identity.sha256,
                "sha1": identity.sha1,
                "md5": identity.md5,
                "size": identity.size,
                "kind": identity.kind.value,
                "mime": identity.mime_hint,
                "architecture": identity.architecture,
            })
        return identity

    def _detect_pe(self, data: bytes) -> str | None:
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew < 0 or e_lfanew + 6 > len(data):
            return None
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return None
        machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
        return self.MACHINE_ARCH.get(machine, "unknown")

    def _looks_like_zip(self, data: bytes) -> bool:
        return any(data.startswith(magic) for magic in self.ZIP_MAGICS)

    def _zip_has_android_manifest(self, path: Path) -> bool:
        try:
            with zipfile.ZipFile(path) as zf:
                return "AndroidManifest.xml" in set(zf.namelist())
        except (zipfile.BadZipFile, OSError):
            return False
