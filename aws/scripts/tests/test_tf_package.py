"""Packages of the Terraform path: reproducible zips of the layer and the four functions."""

from __future__ import annotations

import os
import zipfile
from collections.abc import Sequence
from pathlib import Path
from subprocess import CompletedProcess

import pytest

import tf_package
from iac_common import ScriptError


def aws_tree(root: Path) -> Path:
    package = root / "src" / "calc_core" / "src" / "calc_core"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    return root


def fake_sam(mtime: int, returncode: int = 0):  # type: ignore[no-untyped-def]
    def run(args: Sequence[str], *, timeout: int) -> CompletedProcess[str]:
        build_dir = Path(args[args.index("--build-dir") + 1])
        for logical_id in tf_package.FUNCTIONS.values():
            folder = build_dir / logical_id
            (folder / "__pycache__").mkdir(parents=True)
            (folder / "__pycache__" / "handler.cpython-314.pyc").write_bytes(str(mtime).encode())
            for name in ("handler.py", "aaa.py"):
                (folder / name).write_text(logical_id, encoding="utf-8")
                os.utime(folder / name, (mtime, mtime))
        return CompletedProcess(args, returncode, "", "")

    return run


def test_two_builds_give_the_same_bytes(tmp_path: Path) -> None:
    root = aws_tree(tmp_path / "aws")
    first = tf_package.build_packages(tmp_path / "one", aws_root=root, run=fake_sam(1_000_000_000))
    second = tf_package.build_packages(tmp_path / "two", aws_root=root, run=fake_sam(1_700_000_000))

    assert [path.name for path in first] == [
        "core.zip",
        "calculate.zip",
        "authorizer.zip",
        "handler.zip",
        "ops-publisher.zip",
    ]
    assert [path.read_bytes() for path in first] == [path.read_bytes() for path in second]
    with zipfile.ZipFile(first[1]) as archive:
        assert archive.namelist() == ["aaa.py", "handler.py"]
    with zipfile.ZipFile(first[0]) as archive:
        assert archive.namelist() == ["python/calc_core/__init__.py"]


def test_a_failed_build_stops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = aws_tree(tmp_path / "aws")
    with pytest.raises(ScriptError, match="sam build"):
        tf_package.build_packages(tmp_path / "out", aws_root=root, run=fake_sam(0, returncode=1))

    def refuse(out_dir: Path) -> list[Path]:
        raise ScriptError("no")

    monkeypatch.setattr(tf_package, "build_packages", refuse)
    assert tf_package.main([str(tmp_path / "out")]) == 1
    monkeypatch.setattr(tf_package, "build_packages", lambda out_dir: [out_dir])
    assert tf_package.main([str(tmp_path / "out")]) == 0
