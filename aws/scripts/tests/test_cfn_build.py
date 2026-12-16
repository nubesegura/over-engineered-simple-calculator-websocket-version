"""Layer build: the package lands under python/, caches and old files are not shipped, a missing source fails."""

from __future__ import annotations

from pathlib import Path

import pytest

import cfn_build
from iac_common import ScriptError


def make_source(root: Path) -> None:
    source = root / cfn_build.PACKAGE_SOURCE
    (source / "domain").mkdir(parents=True)
    (source / "__init__.py").write_text("", encoding="utf-8")
    (source / "domain" / "model.py").write_text("X = 1\n", encoding="utf-8")
    (source / "domain" / "__pycache__").mkdir()
    (source / "domain" / "__pycache__" / "model.cpython-314.pyc").write_bytes(b"\0")


def test_layer_holds_the_package_under_python_without_caches(tmp_path: Path) -> None:
    make_source(tmp_path)
    layer = cfn_build.build_layer(tmp_path)
    assert layer == tmp_path / ".build" / "layers" / "core"
    assert (layer / "python" / "calc_core" / "domain" / "model.py").read_text(encoding="utf-8") == "X = 1\n"
    assert not list(layer.rglob("__pycache__"))
    assert [path.name for path in layer.iterdir()] == ["python"]


def test_rebuild_drops_files_that_no_longer_exist(tmp_path: Path) -> None:
    make_source(tmp_path)
    stale = tmp_path / ".build" / "layers" / "core" / "python" / "stale.py"
    stale.parent.mkdir(parents=True)
    stale.write_text("", encoding="utf-8")
    cfn_build.build_layer(tmp_path)
    assert not stale.exists()


def test_missing_source_fails_with_a_clear_message(tmp_path: Path) -> None:
    with pytest.raises(ScriptError, match="source is missing"):
        cfn_build.build_layer(tmp_path)


def test_real_source_builds_into_a_temporary_copy(tmp_path: Path) -> None:
    real = cfn_build.AWS_ROOT / cfn_build.PACKAGE_SOURCE
    assert (real / "__init__.py").is_file()
    (tmp_path / "src").symlink_to(cfn_build.AWS_ROOT / "src")
    layer = cfn_build.build_layer(tmp_path)
    assert (layer / "python" / "calc_core" / "__init__.py").is_file()


def test_main_reports_success_and_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setattr(cfn_build, "build_layer", lambda: (_ for _ in ()).throw(ScriptError("boom")))
    assert cfn_build.main() == 1
    assert "layer build failed: boom" in capsys.readouterr().err
    monkeypatch.setattr(cfn_build, "build_layer", lambda: tmp_path)
    assert cfn_build.main() == 0
    assert capsys.readouterr().out == "layer built\n"
