import os
from pathlib import Path

import pytest

from reverse_agent.core.workspace import Workspace, WorkspacePathError


FAKE_SHA = "a" * 64


def test_workspace_creates_standard_directories(tmp_path):
    ws = Workspace.create(tmp_path, FAKE_SHA)
    assert ws.root == tmp_path / FAKE_SHA
    for name in ["raw", "parsed", "reports", "audit"]:
        assert (ws.root / name).is_dir()


def test_resolve_output_path_allows_relative_inside_workspace(tmp_path):
    ws = Workspace.create(tmp_path, FAKE_SHA)
    out = ws.resolve_output_path("raw/tool.stdout")
    assert out == ws.root / "raw" / "tool.stdout"


def test_resolve_output_path_rejects_traversal(tmp_path):
    ws = Workspace.create(tmp_path, FAKE_SHA)
    with pytest.raises(WorkspacePathError):
        ws.resolve_output_path("../escape.txt")


def test_resolve_output_path_rejects_absolute_path(tmp_path):
    ws = Workspace.create(tmp_path, FAKE_SHA)
    with pytest.raises(WorkspacePathError):
        ws.resolve_output_path("/tmp/escape.txt")


def test_resolve_output_path_rejects_symlink_escape(tmp_path):
    ws = Workspace.create(tmp_path, FAKE_SHA)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = ws.root / "raw" / "link"
    link.symlink_to(outside, target_is_directory=True)
    with pytest.raises(WorkspacePathError):
        ws.resolve_output_path("raw/link/evil.txt")
