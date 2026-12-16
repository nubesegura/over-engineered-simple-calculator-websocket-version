"""Masking helper: every id-like value is masked before use and never reaches outputs, summaries or annotations."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from iac_common import ScriptError
from mask import Masker

BUCKET = "example-artifacts-bucket"
ROLE = "arn:aws:iam::123456789012:role/example-role"


@pytest.fixture
def out() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def files(tmp_path: Path) -> dict[str, str]:
    return {"GITHUB_OUTPUT": str(tmp_path / "output"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}


def test_mask_emits_the_workflow_command_once(out: io.StringIO) -> None:
    masker = Masker(out=out, environ={})
    masker.mask(BUCKET)
    masker.mask(BUCKET)
    assert out.getvalue() == f"::add-mask::{BUCKET}\n"


def test_mask_ignores_empty_values(out: io.StringIO) -> None:
    Masker(out=out, environ={}).mask("")
    assert out.getvalue() == ""


def test_mask_escapes_percent(out: io.StringIO) -> None:
    Masker(out=out, environ={}).mask("a%b")
    assert out.getvalue() == "::add-mask::a%25b\n"


@pytest.mark.parametrize("value", ["a\nb", "a\rb"])
def test_mask_refuses_multiline_values(out: io.StringIO, value: str) -> None:
    with pytest.raises(ScriptError):
        Masker(out=out, environ={}).mask(value)
    assert out.getvalue() == ""


def test_sanitize_replaces_masked_values_account_ids_and_arns(out: io.StringIO) -> None:
    masker = Masker(out=out, environ={})
    masker.mask(BUCKET)
    text = f"failed {BUCKET} in 123456789012 with {ROLE} done"
    cleaned = masker.sanitize(text)
    assert BUCKET not in cleaned
    assert "123456789012" not in cleaned
    assert "arn:aws" not in cleaned
    assert cleaned.startswith("failed ") and cleaned.endswith(" done")


@pytest.mark.parametrize("arn", ["arn:aws:sns:::example-topic", "arn:aws:iam::aws:policy/example"])
def test_an_arn_without_an_account_id_is_still_an_id(out: io.StringIO, files: dict[str, str], arn: str) -> None:
    masker = Masker(out=out, environ=files)
    assert masker.sanitize(f"see {arn} now") == "see *** now"
    with pytest.raises(ScriptError):
        masker.write_summary(arn)


def test_sanitize_keeps_plain_text(out: io.StringIO) -> None:
    assert Masker(out=out, environ={}).sanitize("status ISSUED, 42 items") == "status ISSUED, 42 items"


def test_write_output_writes_a_plain_value(out: io.StringIO, files: dict[str, str]) -> None:
    Masker(out=out, environ=files).write_output("mode", "deploy")
    assert Path(files["GITHUB_OUTPUT"]).read_text(encoding="utf-8") == "mode=deploy\n"


@pytest.mark.parametrize("value", [BUCKET, ROLE, "id 123456789012"])
def test_write_output_refuses_ids(out: io.StringIO, files: dict[str, str], value: str) -> None:
    masker = Masker(out=out, environ=files)
    masker.mask(BUCKET)
    with pytest.raises(ScriptError):
        masker.write_output("value", value)
    assert not Path(files["GITHUB_OUTPUT"]).exists()


@pytest.mark.parametrize("name", ["bad name", "1abc", "a=b", ""])
def test_write_output_refuses_bad_names(out: io.StringIO, files: dict[str, str], name: str) -> None:
    with pytest.raises(ScriptError):
        Masker(out=out, environ=files).write_output(name, "x")


def test_write_output_refuses_multiline_values(out: io.StringIO, files: dict[str, str]) -> None:
    with pytest.raises(ScriptError):
        Masker(out=out, environ=files).write_output("name", "a\nb=c")


def test_write_output_needs_the_runner_file(out: io.StringIO) -> None:
    with pytest.raises(ScriptError):
        Masker(out=out, environ={}).write_output("name", "x")


def test_write_summary_appends_and_refuses_ids(out: io.StringIO, files: dict[str, str]) -> None:
    masker = Masker(out=out, environ=files)
    masker.mask(BUCKET)
    masker.write_summary("custom domain: set")
    with pytest.raises(ScriptError):
        masker.write_summary(f"bucket {BUCKET}")
    assert Path(files["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8") == "custom domain: set\n"


def test_write_summary_needs_the_runner_file(out: io.StringIO) -> None:
    with pytest.raises(ScriptError):
        Masker(out=out, environ={}).write_summary("x")


def test_annotation_is_sanitized(out: io.StringIO) -> None:
    masker = Masker(out=out, environ={})
    masker.mask(BUCKET)
    masker.annotate("error", f"cannot reach {BUCKET}\nsecond line")
    line = out.getvalue().splitlines()[-1]
    assert line.startswith("::error::")
    assert BUCKET not in out.getvalue().split("\n", 1)[1]
    assert "\n" not in line


def test_annotation_refuses_unknown_levels(out: io.StringIO) -> None:
    with pytest.raises(ScriptError):
        Masker(out=out, environ={}).annotate("debug", "x")
