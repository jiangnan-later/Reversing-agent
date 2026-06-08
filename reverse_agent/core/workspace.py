from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


class WorkspacePathError(ValueError):
    pass


_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


@dataclass(frozen=True)
class Workspace:
    root: Path

    @classmethod
    def create(cls, base_dir: str | Path, sha256: str) -> "Workspace":
        if not _SHA256_RE.match(sha256):
            raise WorkspacePathError("workspace id must be a sha256 hex string")
        root = (Path(base_dir) / sha256.lower()).resolve()
        root.mkdir(parents=True, exist_ok=True)
        for name in ("raw", "parsed", "reports", "audit"):
            (root / name).mkdir(exist_ok=True)
        return cls(root=root)

    def resolve_output_path(self, relative_path: str | Path) -> Path:
        candidate = Path(relative_path)
        if candidate.is_absolute():
            raise WorkspacePathError("absolute output paths are not allowed")
        if any(part == ".." for part in candidate.parts):
            raise WorkspacePathError("path traversal is not allowed")
        resolved = (self.root / candidate).resolve(strict=False)
        try:
            resolved.relative_to(self.root)
        except ValueError as exc:
            raise WorkspacePathError("resolved path escapes workspace") from exc

        # If any existing parent is a symlink that resolves outside, reject.
        current = self.root
        for part in candidate.parts[:-1]:
            current = current / part
            if current.exists() and current.is_symlink():
                try:
                    current.resolve(strict=True).relative_to(self.root)
                except ValueError as exc:
                    raise WorkspacePathError("symlink escapes workspace") from exc
        return resolved
