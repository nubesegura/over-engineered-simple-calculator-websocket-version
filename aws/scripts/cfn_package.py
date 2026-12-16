"""Packaging of the root stack and the integrity check of its nested templates (requirements 9.2 and 14.4).

``package`` runs ``sam build`` (installs the function dependencies) and ``sam package`` of the root template to the
add-ons artifacts bucket under the prefix ``{repository}/{env}``. The output of a failed command is printed only
after ``Masker.sanitize`` (last lines, bucket names, account ids and ARNs replaced; design S-02); the output of a
successful one is dropped. The packaged root stays in a temporary folder and is never uploaded as a workflow artifact.

``verify_integrity`` compares, for every nested stack of a root change set, what CloudFormation holds
(``GetTemplate``, stage ``Original``, of the nested change set) with the child that ``sam package`` uploaded, and
checks that every asset location inside the uploaded child (function and layer code, the AppSync schema and resolver
code) points into the artifacts bucket instead of a local path. Messages carry logical ids only.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from subprocess import CompletedProcess
from typing import Any, Protocol
from urllib.parse import unquote, urlsplit

import yaml
from botocore.exceptions import BotoCoreError, ClientError

from iac_common import CLOUDFORMATION_DIR, ScriptError, load_registry, run_command
from mask import Masker

STACK_TYPE = "AWS::CloudFormation::Stack"
ASSET_KEYS = ("CodeUri", "ContentUri", "DefinitionS3Location", "CodeS3Location")
COMMAND_TIMEOUT_SECONDS = 900
FAILURE_TAIL_LINES = 20
MAX_TEMPLATE_BYTES = 1_048_576  # the CloudFormation limit of a template read from S3
CHANGE_SET_TYPES = ("CREATE", "UPDATE")
_PATH_STYLE_HOST = re.compile(r"s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com")
_VIRTUAL_HOST = re.compile(r"(?P<bucket>.+)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com")


class CommandRunner(Protocol):
    """``iac_common.run_command`` shape; tests replace it so that nothing runs ``sam`` for real."""

    def __call__(self, args: Sequence[str], *, timeout: int) -> CompletedProcess[str]: ...


class IntegrityError(ScriptError):
    """A nested template differs from the packaged child, or an asset location is not in the artifacts bucket."""


@dataclass(frozen=True)
class PackageResult:
    """The packaged root that ``sam package`` wrote."""

    packaged_template: Path


def _run(run: CommandRunner, command: list[str], masker: Masker) -> None:
    result = run(command, timeout=COMMAND_TIMEOUT_SECONDS)
    if result.returncode != 0:
        lines = [line for line in f"{result.stdout or ''}\n{result.stderr or ''}".splitlines() if line.strip()]
        for line in lines[-FAILURE_TAIL_LINES:]:
            masker.annotate("error", line)
        raise ScriptError(f"'{' '.join(command[:2])}' failed")


def package(
    env: str,
    *,
    bucket: str,
    work_dir: Path,
    masker: Masker,
    run: CommandRunner = run_command,
    base: Path = CLOUDFORMATION_DIR,
) -> PackageResult:
    """``sam build`` and ``sam package`` of the root template of ``env``; ``bucket`` is already masked in ``masker``."""
    registry = load_registry(base / "templates" / "stacks.json")
    entry = registry["environments"][env]
    prefix = str(registry["artifactsPrefixPattern"]).format(repository=registry["repository"], env=env)
    build_dir = work_dir / "build"
    packaged = work_dir / "packaged.yaml"
    _run(
        run,
        ["sam", "build", "--template-file", str(base / entry["template"]), "--build-dir", str(build_dir)],
        masker,
    )
    _run(
        run,
        [
            "sam",
            "package",
            "--template-file",
            str(build_dir / "template.yaml"),
            "--output-template-file",
            str(packaged),
            "--s3-bucket",
            bucket,
            "--s3-prefix",
            prefix,
            "--region",
            str(entry["region"]),
        ],
        masker,
    )
    if not packaged.is_file():
        raise ScriptError("sam package wrote no template")
    return PackageResult(packaged)


class _TemplateLoader(yaml.SafeLoader):
    """Safe loader that accepts the short intrinsic tags (``!Ref``, ``!Sub``, ...) of a template."""


def _construct_tagged(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_mapping(node, deep=True)  # type: ignore[arg-type]


_TemplateLoader.add_multi_constructor("!", _construct_tagged)


def _load_template(text: str, label: str) -> dict[str, Any]:
    try:
        document = yaml.load(text, Loader=_TemplateLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError:
        raise IntegrityError(f"{label} is not valid YAML") from None
    if not isinstance(document, dict):
        raise IntegrityError(f"{label} is not a template")
    return document


def s3_location(value: Any) -> tuple[str, str] | None:
    """Bucket and key of an ``s3://`` or HTTPS S3 URL, or of a ``{Bucket, Key}`` mapping; ``None`` otherwise."""
    if isinstance(value, dict):
        bucket, key = value.get("Bucket"), value.get("Key")
        return (bucket, key) if isinstance(bucket, str) and isinstance(key, str) and bucket and key else None
    if not isinstance(value, str):
        return None
    parts = urlsplit(value)
    host, path = (parts.hostname or "").lower(), unquote(parts.path).lstrip("/")
    if parts.scheme == "s3":
        return (host, path) if host and path else None
    if parts.scheme == "https" and _PATH_STYLE_HOST.fullmatch(host):
        bucket, _, key = path.partition("/")
        return (bucket, key) if bucket and key else None
    virtual = _VIRTUAL_HOST.fullmatch(host)
    if parts.scheme == "https" and virtual and path:
        return virtual.group("bucket"), path
    return None


def packaged_nested_urls(packaged_template: Path) -> dict[str, str]:
    """Logical id -> ``TemplateURL`` of every nested stack of the packaged root."""
    try:
        text = packaged_template.read_text(encoding="utf-8")
    except OSError:
        raise IntegrityError("the packaged template cannot be read") from None
    resources = _load_template(text, "the packaged template").get("Resources")
    if not isinstance(resources, dict):
        raise IntegrityError("the packaged template has no Resources")
    urls: dict[str, str] = {}
    for logical_id, resource in resources.items():
        if isinstance(resource, dict) and resource.get("Type") == STACK_TYPE:
            url = (resource.get("Properties") or {}).get("TemplateURL")
            if not isinstance(url, str):
                raise IntegrityError(f"{logical_id} has no S3 TemplateURL in the packaged template")
            urls[str(logical_id)] = url
    return urls


def _asset_problems(node: Any, bucket: str) -> list[str]:
    """Asset keys whose value is not a location inside the artifacts bucket (names of the keys only)."""
    problems: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ASSET_KEYS:
                location = s3_location(value)
                if location is None or location[0] != bucket:
                    problems.append(str(key))
            else:
                problems += _asset_problems(value, bucket)
    elif isinstance(node, list):
        for item in node:
            problems += _asset_problems(item, bucket)
    return problems


def _digest(data: bytes) -> str:
    """SHA-256 ignoring trailing whitespace, which a service may add or drop when it stores a template."""
    return hashlib.sha256(data.rstrip(b"\r\n \t")).hexdigest()


def _read_child(s3: Any, logical_id: str, url: str, bucket: str) -> bytes:
    location = s3_location(url)
    if location is None or location[0] != bucket:
        raise IntegrityError(f"the template of {logical_id} is not in the artifacts bucket")
    try:
        data: bytes = s3.get_object(Bucket=location[0], Key=location[1])["Body"].read(MAX_TEMPLATE_BYTES + 1)
    except (ClientError, BotoCoreError, KeyError) as exc:
        raise IntegrityError(f"the uploaded template of {logical_id} cannot be read ({type(exc).__name__})") from None
    if len(data) > MAX_TEMPLATE_BYTES:
        raise IntegrityError(f"the uploaded template of {logical_id} is larger than {MAX_TEMPLATE_BYTES} bytes")
    return data


def _nested_change_sets(changes: Sequence[dict[str, Any]]) -> dict[str, str]:
    found: dict[str, str] = {}
    for change in changes:
        detail = change.get("ResourceChange") or {}
        if detail.get("ResourceType") == STACK_TYPE and detail.get("ChangeSetId"):
            found[str(detail["LogicalResourceId"])] = str(detail["ChangeSetId"])
    return found


def verify_integrity(
    cfn: Any,
    s3: Any,
    *,
    changes: Sequence[dict[str, Any]],
    packaged_template: Path,
    change_set_type: str,
    bucket: str,
) -> None:
    """Raise IntegrityError when a nested template CloudFormation holds is not the packaged child.

    A CREATE change set needs a nested change set for every declared nested stack; an UPDATE needs one only for the
    stacks that changed. A nested change set of a stack the package does not declare is refused.
    """
    if change_set_type not in CHANGE_SET_TYPES:
        raise IntegrityError("the change set type must be CREATE or UPDATE")
    declared = packaged_nested_urls(packaged_template)
    found = _nested_change_sets(changes)
    for logical_id in found:
        if logical_id not in declared:
            raise IntegrityError(f"{logical_id} is not a nested stack of the package")
    if change_set_type == "CREATE":
        for logical_id in declared:
            if logical_id not in found:
                raise IntegrityError(f"{logical_id} has no nested change set")
    for logical_id, nested_id in found.items():
        uploaded = _read_child(s3, logical_id, declared[logical_id], bucket)
        problems = _asset_problems(_load_template(uploaded.decode("utf-8", "replace"), logical_id), bucket)
        if problems:
            raise IntegrityError(
                f"{logical_id} has asset locations outside the artifacts bucket: {', '.join(problems)}"
            )
        try:
            body = cfn.get_template(ChangeSetName=nested_id, TemplateStage="Original")["TemplateBody"]
        except (ClientError, BotoCoreError, KeyError) as exc:
            raise IntegrityError(f"the nested template of {logical_id} cannot be read ({type(exc).__name__})") from None
        if not isinstance(body, str) or _digest(body.encode("utf-8")) != _digest(uploaded):
            raise IntegrityError(f"the template of {logical_id} differs from the upload")
