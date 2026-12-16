"""Packaging commands and the integrity check of the nested templates (fakes only: no sam, no AWS)."""

from __future__ import annotations

import io
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError

import cfn_package
from cfn_package import IntegrityError
from iac_common import ScriptError
from mask import Masker

BUCKET = "example-artifacts-bucket"
ACCOUNT = "123456789012"
ARN = f"arn:aws:iam::{ACCOUNT}:role/example"
PREFIX = "over-engineered-simple-calculator-websocket-version/dev"
NESTED = ("SecurityStack", "DataStack", "OpsStack", "ApiStack")


def child_body(logical: str, code_uri: str | None = None) -> str:
    uri = code_uri or f"s3://{BUCKET}/{PREFIX}/{logical}-code"
    return (
        f"Description: {logical}\nResources:\n  Fn:\n    Type: AWS::Serverless::Function\n    Properties:\n"
        f"      CodeUri: {uri}\n  Schema:\n    Type: AWS::AppSync::GraphQLSchema\n    Properties:\n"
        f"      DefinitionS3Location: s3://{BUCKET}/{PREFIX}/schema\n  Tagged:\n    Value: !Sub '${{AWS::Region}}'\n"
    )


def write_packaged(path: Path, url_style: str = "s3") -> Path:
    lines = ["Resources:"]
    for logical in NESTED:
        key = f"{PREFIX}/{logical}.template"
        url = f"s3://{BUCKET}/{key}" if url_style == "s3" else f"https://s3.us-east-2.amazonaws.com/{BUCKET}/{key}"
        lines += [
            f"  {logical}:",
            "    Type: AWS::CloudFormation::Stack",
            "    Properties:",
            f"      TemplateURL: {url}",
        ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class FakeS3:
    def __init__(self, bodies: dict[str, str]) -> None:
        self.bodies = bodies
        self.fail: Exception | None = None

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        if self.fail:
            raise self.fail
        logical = Key.rsplit("/", 1)[1].removesuffix(".template")
        return {"Body": io.BytesIO(self.bodies[logical].encode("utf-8"))}


class FakeCfn:
    def __init__(self, bodies: dict[str, str]) -> None:
        self.bodies = bodies
        self.fail: Exception | None = None

    def get_template(self, ChangeSetName: str, TemplateStage: str) -> dict[str, Any]:
        assert TemplateStage == "Original"
        if self.fail:
            raise self.fail
        return {"TemplateBody": self.bodies[ChangeSetName.removeprefix("nested-")]}


def changes(*logical_ids: str) -> list[dict[str, Any]]:
    return [
        {
            "Type": "Resource",
            "ResourceChange": {
                "Action": "Modify",
                "LogicalResourceId": logical,
                "ResourceType": cfn_package.STACK_TYPE,
                "ChangeSetId": f"nested-{logical}",
            },
        }
        for logical in logical_ids
    ]


@pytest.fixture
def bodies() -> dict[str, str]:
    return {logical: child_body(logical) for logical in NESTED}


def verify(
    tmp_path: Path,
    bodies: dict[str, str],
    *,
    cloud: dict[str, str] | None = None,
    found: Sequence[str] = NESTED,
    kind: str = "CREATE",
    url_style: str = "s3",
    s3: FakeS3 | None = None,
    cfn: FakeCfn | None = None,
) -> None:
    cfn_package.verify_integrity(
        cfn or FakeCfn(cloud or bodies),
        s3 or FakeS3(bodies),
        changes=changes(*found),
        packaged_template=write_packaged(tmp_path / "packaged.yaml", url_style),
        change_set_type=kind,
        bucket=BUCKET,
    )


def test_matching_children_pass_for_create_and_for_update(tmp_path: Path, bodies: dict[str, str]) -> None:
    verify(tmp_path, bodies)
    verify(tmp_path, bodies, found=("ApiStack",), kind="UPDATE", url_style="https")


def test_trailing_whitespace_is_ignored(tmp_path: Path, bodies: dict[str, str]) -> None:
    cloud = {key: value + "\n\n" for key, value in bodies.items()}
    verify(tmp_path, bodies, cloud=cloud)


def test_a_changed_child_is_refused_by_name(tmp_path: Path, bodies: dict[str, str]) -> None:
    cloud = {**bodies, "DataStack": bodies["DataStack"] + "# changed\n"}
    with pytest.raises(IntegrityError, match="template of DataStack differs from the upload"):
        verify(tmp_path, bodies, cloud=cloud)


def test_a_non_text_template_body_is_refused(tmp_path: Path, bodies: dict[str, str]) -> None:
    cfn = FakeCfn({**bodies, "SecurityStack": None})  # type: ignore[dict-item]
    with pytest.raises(IntegrityError, match="SecurityStack differs"):
        verify(tmp_path, bodies, cfn=cfn)


def test_a_local_asset_path_in_a_child_is_refused(tmp_path: Path, bodies: dict[str, str]) -> None:
    bodies["ApiStack"] = child_body("ApiStack", "../../../src/services/calculate/")
    with pytest.raises(IntegrityError, match="ApiStack has asset locations outside the artifacts bucket: CodeUri"):
        verify(tmp_path, bodies)


def test_an_asset_in_another_bucket_is_refused(tmp_path: Path, bodies: dict[str, str]) -> None:
    bodies["ApiStack"] = child_body("ApiStack", "s3://other-bucket/key")
    with pytest.raises(IntegrityError, match="CodeUri"):
        verify(tmp_path, bodies)


def test_an_unpackaged_appsync_location_is_refused(tmp_path: Path, bodies: dict[str, str]) -> None:
    bodies["ApiStack"] = bodies["ApiStack"].replace(f"s3://{BUCKET}/{PREFIX}/schema", "../../../src/graphql/schema")
    with pytest.raises(IntegrityError, match="DefinitionS3Location"):
        verify(tmp_path, bodies)


def test_a_missing_nested_change_set_refuses_a_create(tmp_path: Path, bodies: dict[str, str]) -> None:
    with pytest.raises(IntegrityError, match="OpsStack has no nested change set"):
        verify(tmp_path, bodies, found=("SecurityStack", "DataStack", "ApiStack"))


def test_an_update_may_cover_only_the_changed_stacks(tmp_path: Path, bodies: dict[str, str]) -> None:
    verify(tmp_path, bodies, found=("OpsStack",), kind="UPDATE")


def test_an_undeclared_nested_change_set_is_refused(tmp_path: Path, bodies: dict[str, str]) -> None:
    with pytest.raises(IntegrityError, match="ExtraStack is not a nested stack of the package"):
        cfn_package.verify_integrity(
            FakeCfn(bodies),
            FakeS3(bodies),
            changes=changes("ExtraStack"),
            packaged_template=write_packaged(tmp_path / "p.yaml"),
            change_set_type="UPDATE",
            bucket=BUCKET,
        )


def test_the_change_set_type_is_closed(tmp_path: Path, bodies: dict[str, str]) -> None:
    with pytest.raises(IntegrityError, match="CREATE or UPDATE"):
        verify(tmp_path, bodies, kind="IMPORT")


def test_a_child_stored_outside_the_bucket_is_refused_before_reading(tmp_path: Path, bodies: dict[str, str]) -> None:
    packaged = tmp_path / "p.yaml"
    write_packaged(packaged)
    packaged.write_text(packaged.read_text(encoding="utf-8").replace(BUCKET, "other-bucket"), encoding="utf-8")
    s3 = FakeS3(bodies)
    s3.fail = AssertionError("must not be read")
    with pytest.raises(IntegrityError, match="not in the artifacts bucket"):
        cfn_package.verify_integrity(
            FakeCfn(bodies),
            s3,
            changes=changes("ApiStack"),
            packaged_template=packaged,
            change_set_type="UPDATE",
            bucket=BUCKET,
        )


@pytest.mark.parametrize("target", ["s3", "cfn"])
def test_read_failures_name_the_class_only(tmp_path: Path, bodies: dict[str, str], target: str) -> None:
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": BUCKET}}, "GetObject")
    s3, cfn = FakeS3(bodies), FakeCfn(bodies)
    (s3 if target == "s3" else cfn).fail = error
    with pytest.raises(IntegrityError, match="cannot be read \\(ClientError\\)") as caught:
        verify(tmp_path, bodies, s3=s3, cfn=cfn)
    assert BUCKET not in str(caught.value)


def test_an_oversized_child_is_refused(tmp_path: Path, bodies: dict[str, str]) -> None:
    bodies["ApiStack"] = "a: " + "x" * (cfn_package.MAX_TEMPLATE_BYTES + 10)
    with pytest.raises(IntegrityError, match="larger than"):
        verify(tmp_path, bodies, found=("ApiStack",), kind="UPDATE")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("[1, 2]", "is not a template"),
        ("a: [unclosed", "not valid YAML"),
        ("Description: none\n", "has no Resources"),
        (
            "Resources:\n  S:\n    Type: AWS::CloudFormation::Stack\n    Properties:\n      TemplateURL: {Ref: X}\n",
            "no S3 TemplateURL",
        ),
    ],
)
def test_a_bad_packaged_root_is_refused(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(IntegrityError, match=message):
        cfn_package.packaged_nested_urls(path)


def test_a_missing_packaged_root_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="cannot be read"):
        cfn_package.packaged_nested_urls(tmp_path / "missing.yaml")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("s3://bucket-a/path/key", ("bucket-a", "path/key")),
        ("https://s3.us-east-2.amazonaws.com/bucket-a/path/key", ("bucket-a", "path/key")),
        ("https://s3.amazonaws.com/bucket-a/key", ("bucket-a", "key")),
        ("https://bucket-a.s3.us-east-2.amazonaws.com/path/key", ("bucket-a", "path/key")),
        ("https://s3-bucket.s3.amazonaws.com/key", ("s3-bucket", "key")),
        ({"Bucket": "bucket-a", "Key": "k"}, ("bucket-a", "k")),
        ("../local/path", None),
        ("s3://bucket-only", None),
        ("https://example.com/bucket/key", None),
        ({"Fn::Sub": "x"}, None),
        (3, None),
    ],
)
def test_s3_location_forms(value: Any, expected: tuple[str, str] | None) -> None:
    assert cfn_package.s3_location(value) == expected


class Recorder:
    def __init__(self, *, fail_on: str = "", write: bool = True) -> None:
        self.commands: list[list[str]] = []
        self.timeouts: list[int] = []
        self.fail_on = fail_on
        self.write = write

    def __call__(self, args: Sequence[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
        self.commands.append(list(args))
        self.timeouts.append(timeout)
        code = 1 if args[1] == self.fail_on else 0
        if args[1] == "package" and self.write and code == 0:
            Path(args[args.index("--output-template-file") + 1]).write_text("Resources: {}\n", encoding="utf-8")
        stderr = "\n".join([f"{BUCKET} {ARN} {ACCOUNT}", *(f"line {i}" for i in range(30))]) if code else BUCKET
        return subprocess.CompletedProcess(list(args), code, stdout=f"uploaded to {BUCKET}", stderr=stderr)


def masker(out: io.StringIO | None = None) -> Masker:
    result = Masker(out=io.StringIO() if out is None else out, environ={})
    result.mask(BUCKET)
    return result


def test_package_builds_then_packages_to_the_bucket_with_the_prefix(tmp_path: Path) -> None:
    run = Recorder()
    result = cfn_package.package("dev", bucket=BUCKET, work_dir=tmp_path, masker=masker(), run=run)
    build, package = run.commands
    assert build[:2] == ["sam", "build"]
    assert build[build.index("--template-file") + 1].endswith("templates/root.yaml")
    assert package[:2] == ["sam", "package"]
    assert package[package.index("--s3-bucket") + 1] == BUCKET
    assert package[package.index("--s3-prefix") + 1] == PREFIX
    assert package[package.index("--region") + 1] == "us-east-2"
    assert result.packaged_template == tmp_path / "packaged.yaml"
    assert all(timeout == cfn_package.COMMAND_TIMEOUT_SECONDS for timeout in run.timeouts)


@pytest.mark.parametrize("step", ["build", "package"])
def test_a_failed_command_prints_its_sanitized_tail(tmp_path: Path, step: str) -> None:
    out = io.StringIO()
    with pytest.raises(ScriptError) as caught:
        cfn_package.package("dev", bucket=BUCKET, work_dir=tmp_path, masker=masker(out), run=Recorder(fail_on=step))
    assert str(caught.value) == f"'sam {step}' failed"
    printed = out.getvalue()
    lines = [line for line in printed.splitlines() if line.startswith("::error::")]
    assert len(lines) == cfn_package.FAILURE_TAIL_LINES
    assert lines[-1] == "::error::line 29"
    assert BUCKET not in printed.replace("::add-mask::" + BUCKET, "")
    assert ARN not in printed and ACCOUNT not in printed


def test_a_failure_with_ids_in_the_first_lines_shows_them_masked(tmp_path: Path) -> None:
    class Short(Recorder):
        def __call__(self, args: Sequence[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(list(args), 1, stdout="", stderr=f"{BUCKET} {ARN} {ACCOUNT}\n\n")

    out = io.StringIO()
    with pytest.raises(ScriptError):
        cfn_package.package("dev", bucket=BUCKET, work_dir=tmp_path, masker=masker(out), run=Short())
    assert out.getvalue().splitlines()[-1] == "::error::*** *** ***"


def test_package_requires_the_packaged_template(tmp_path: Path) -> None:
    with pytest.raises(ScriptError, match="wrote no template"):
        cfn_package.package("dev", bucket=BUCKET, work_dir=tmp_path, masker=masker(), run=Recorder(write=False))
