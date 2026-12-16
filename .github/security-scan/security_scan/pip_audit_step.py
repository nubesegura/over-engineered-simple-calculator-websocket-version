"""pip-audit step: validate the reviewed ignore list, audit every manifest and report the findings."""

import json
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from security_scan.common import Runner, ScanError, md_table, run_command, write_summary
from security_scan.manifests import Manifest, first_party_note, materialize

MAX_EXPIRY_DAYS = 90
PIP_AUDIT_TIMEOUT_SECONDS = 900
_RETRYABLE = re.compile(
    r"resolution|connection|max retries|timed out|temporary failure|name or service|read timeout|"
    r"remote end closed|service unavailable|bad gateway|http(?:s)? ?error|could not find a version",
    re.IGNORECASE,
)


class IgnoreListError(ScanError):
    """The ignore file has invalid entries; the message names each of them."""


@dataclass(frozen=True)
class IgnoreEntry:
    """One reviewed exception: advisory id, package, reason and the day it stops being valid."""

    id: str
    package: str
    reason: str
    expires: date


@dataclass(frozen=True)
class Finding:
    """One vulnerable dependency of one manifest."""

    manifest: str
    package: str
    version: str
    advisory: str
    fixed: str


def today_utc() -> date:
    """Return the current date in UTC."""
    return datetime.now(UTC).date()


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _parse_expiry(value: object) -> date | None:
    if isinstance(value, datetime):
        return None
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def _expiry_problems(name: str, expires: date | None, today: date) -> list[str]:
    if expires is None:
        return [f"{name}: expires is not an ISO date (YYYY-MM-DD)"]
    if expires < today:
        return [f"{name}: expired on {expires.isoformat()}"]
    if expires - today > timedelta(days=MAX_EXPIRY_DAYS):
        return [f"{name}: expires on {expires.isoformat()}, more than {MAX_EXPIRY_DAYS} days ahead"]
    return []


def validate_ignore(raw: Any, today: date) -> list[IgnoreEntry]:
    """Validate the parsed ignore file; raise one error naming every invalid entry."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise IgnoreListError("ignore file: expected a list of entries")
    entries: list[IgnoreEntry] = []
    problems: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(raw, start=1):
        mapping = item if isinstance(item, dict) else {}
        advisory = _text(mapping.get("id"))
        name = f'entry "{advisory}"' if advisory else f"entry #{index}"
        if not advisory:
            problems.append(f"{name}: id is missing")
        elif advisory in seen:
            problems.append(f"{name}: duplicate id")
        seen.add(advisory)
        if not _text(mapping.get("package")):
            problems.append(f"{name}: package is missing")
        if not _text(mapping.get("reason")):
            problems.append(f"{name}: reason is missing or blank")
        expires = _parse_expiry(mapping.get("expires"))
        problems.extend(_expiry_problems(name, expires, today))
        if advisory and expires is not None:
            entries.append(IgnoreEntry(advisory, _text(mapping.get("package")), _text(mapping.get("reason")), expires))
    if problems:
        raise IgnoreListError("invalid pip-audit ignore entries: " + "; ".join(problems))
    return entries


def load_ignore(path: Path, today: date) -> list[IgnoreEntry]:
    """Read and validate the ignore file; a missing file means an empty list."""
    if not path.is_file():
        return []
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise IgnoreListError(f"ignore file {path}: invalid YAML: {error}") from error
    return validate_ignore(raw, today)


def build_command(requirement_file: Path, ignore: Sequence[IgnoreEntry]) -> list[str]:
    """Return the pip-audit command line for one requirements file."""
    command = ["pip-audit", "--strict", "--progress-spinner", "off", "--format", "json", "-r", str(requirement_file)]
    for entry in ignore:
        command += ["--ignore-vuln", entry.id]
    return command


def _parse_findings(manifest: str, stdout: str) -> list[Finding] | None:
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    dependencies = data.get("dependencies") if isinstance(data, dict) else None
    if not isinstance(dependencies, list):
        return None
    findings: dict[tuple[str, str, str], Finding] = {}
    for dependency in dependencies:
        for vuln in dependency.get("vulns") or []:
            fixed = ", ".join(str(item) for item in vuln.get("fix_versions") or []) or "none"
            name, version, advisory = str(dependency.get("name")), str(dependency.get("version")), str(vuln.get("id"))
            findings[(name, version, advisory)] = Finding(manifest, name, version, advisory, fixed)
    return list(findings.values())


def audit_manifest(
    manifest: Manifest, requirement_file: Path, ignore: Sequence[IgnoreEntry], runner: Runner
) -> tuple[list[Finding], str | None]:
    """Audit one manifest; return its findings and an error text when the audit itself failed."""
    command = build_command(requirement_file, ignore)
    result = runner(command, timeout=PIP_AUDIT_TIMEOUT_SECONDS)
    findings = _parse_findings(manifest.path, result.stdout)
    if findings is None and result.returncode != 0 and _RETRYABLE.search(result.stderr):
        result = runner(command, timeout=PIP_AUDIT_TIMEOUT_SECONDS)
        findings = _parse_findings(manifest.path, result.stdout)
    if findings:
        return findings, None
    if findings is None or result.returncode != 0:
        detail = " ".join(result.stderr.split())[-300:]
        kind = "resolution failure" if _RETRYABLE.search(result.stderr) else "pip-audit failure"
        return [], f"{manifest.path}: {kind} (not a vulnerability), exit code {result.returncode}: {detail}"
    return [], None


def render_report(manifests: Sequence[Manifest], findings: Sequence[Finding], errors: Sequence[str]) -> str:
    """Return the Markdown report of the run."""
    lines = ["### pip-audit", "", f"Manifests audited: {len(manifests)}", *first_party_note(list(manifests))]
    if findings:
        rows = [(f.manifest, f.package, f.version, f.advisory, f.fixed) for f in findings]
        lines += ["", md_table(("Manifest", "Package", "Version", "Advisory", "Fixed in"), rows)]
    if errors:
        lines += ["", "Audit could not complete:", *(f"- {error}" for error in errors)]
    if not findings and not errors:
        lines += ["", "No known vulnerabilities."]
    return "\n".join(lines)


def run_pip_audit(
    manifests: Sequence[Manifest],
    *,
    root: Path,
    ignore_path: Path,
    today: date | None = None,
    runner: Runner = run_command,
) -> int:
    """Audit every manifest; return 1 on any finding, invalid ignore file or failed audit, else 0."""
    try:
        ignore = load_ignore(ignore_path, today or today_utc())
    except IgnoreListError as error:
        write_summary(f"### pip-audit\n\nIgnore file rejected: {error}")
        return 1
    findings: list[Finding] = []
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pip-audit-") as scratch:
        for position, manifest in enumerate(manifests):
            requirement_file = materialize(manifest, Path(scratch) / str(position), root=root)
            found, failure = audit_manifest(manifest, requirement_file, ignore, runner)
            findings.extend(found)
            if failure:
                errors.append(failure)
    write_summary(render_report(manifests, findings, errors))
    return 1 if findings or errors else 0
