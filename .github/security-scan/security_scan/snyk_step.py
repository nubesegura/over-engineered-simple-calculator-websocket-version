"""Snyk Open Source step: decide whether to run, test every manifest and classify the result."""

import json
import os
import re
import sys
import tempfile
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from security_scan.common import Runner, md_table, run_command, warn, write_summary
from security_scan.manifests import Manifest, first_party_note, is_dependency_file, materialize

Visibility = Literal["public", "private"]
Outcome = Literal["clean", "findings", "skip", "error", "no_project"]

SNYK_TEST_TIMEOUT_SECONDS = 900
INSTALL_TIMEOUT_SECONDS = 900
LISTED_SEVERITIES = ("medium", "low")

# Authentication failure. Captured from the real CLI v1.1309.0 on 2026-12-04 with a deliberately invalid token:
# exit code 2 and {"ok": false, "error": "Use `snyk auth` to authenticate.", "path": ...}. The error catalog entry
# is documented at https://docs.snyk.io/scan-fix-and-prevent/prevent/error-catalog (SNYK-0005, HTTP 401).
AUTH_FAILURE_PATTERNS = (
    re.compile(r"snyk auth", re.IGNORECASE),
    re.compile(r"authentication (?:error|failed)", re.IGNORECASE),
    re.compile(r"SNYK-0005"),
)

# Monthly test quota exhausted. UNVERIFIED until a real quota error is seen: taken from the Snyk error catalog,
# https://docs.snyk.io/scan-fix-and-prevent/prevent/error-catalog (SNYK-0006 "Test limit reached", HTTP 429,
# "You have reached the maximum number of tests in your Snyk plan").
QUOTA_EXCEEDED_PATTERNS = (
    re.compile(r"SNYK-0006"),
    re.compile(r"test limit reached", re.IGNORECASE),
    re.compile(r"maximum number of tests", re.IGNORECASE),
)

_ERROR_FIELDS = ("error", "message", "code", "errorCode", "name")


@dataclass(frozen=True)
class Vulnerability:
    """One Snyk finding of one package."""

    id: str
    package: str
    version: str
    severity: str
    upgrade: str


@dataclass(frozen=True)
class SnykResult:
    """The classified outcome of one ``snyk test`` call."""

    outcome: Outcome
    vulnerabilities: tuple[Vulnerability, ...] = ()
    message: str = ""


@dataclass
class SnykRun:
    """What a run collected, for the report."""

    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tested: int = 0


def should_run(
    visibility: Visibility,
    event: str,
    changed_files: Collection[str],
    ref: str,
    manifest_paths: Collection[str] = (),
) -> bool:
    """Public repositories always run; private ones for dependency changes, pushes to main, schedule and manual runs."""
    if visibility == "public":
        return True
    if event == "pull_request":
        paths = set(manifest_paths)
        return any(name in paths or is_dependency_file(name) for name in changed_files)
    if event == "push":
        return ref in ("main", "refs/heads/main")
    return event in ("schedule", "workflow_dispatch")


def _error_text(payload: Any) -> str:
    entries = payload if isinstance(payload, list) else [payload]
    parts = [
        str(entry[key])
        for entry in entries
        if isinstance(entry, dict)
        for key in _ERROR_FIELDS
        if entry.get(key) not in (None, "")
    ]
    return " ".join(parts)


def _upgrade(raw: dict[str, Any]) -> str:
    path = [str(step) for step in raw.get("upgradePath") or [] if step]
    if path:
        return path[-1]
    fixed = [str(item) for item in raw.get("fixedIn") or []]
    return ", ".join(fixed) or "none"


def _vulnerabilities(payload: Any) -> list[Vulnerability]:
    found: dict[tuple[str, str, str], Vulnerability] = {}
    for entry in payload if isinstance(payload, list) else [payload]:
        if not isinstance(entry, dict):
            continue
        for raw in entry.get("vulnerabilities") or []:
            vuln = Vulnerability(
                id=str(raw.get("id")),
                package=str(raw.get("packageName") or raw.get("name")),
                version=str(raw.get("version")),
                severity=str(raw.get("severity", "")).lower(),
                upgrade=_upgrade(raw),
            )
            found[(vuln.id, vuln.package, vuln.version)] = vuln
    return sorted(found.values(), key=lambda v: (v.package, v.id))


def is_blocking(vulnerability: Vulnerability) -> bool:
    """High, critical and any severity that is missing or unknown block; only medium and low are listed."""
    return vulnerability.severity not in LISTED_SEVERITIES


def classify(returncode: int, stdout: str, stderr: str = "") -> SnykResult:
    """Turn the exit code and JSON output of one ``snyk test`` into a result."""
    if returncode == 0:
        return SnykResult("clean")
    if returncode == 3:
        return SnykResult("no_project", message="no supported project found")
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return SnykResult("error", message=f"Snyk exit code {returncode} without JSON output: {stderr.strip()[:300]}")
    if returncode == 1:
        found = tuple(_vulnerabilities(payload))
        if not found:
            return SnykResult("error", message="Snyk exit code 1 but no vulnerability could be read from its output")
        return SnykResult("findings", found)
    text = _error_text(payload)
    if any(pattern.search(text) for pattern in QUOTA_EXCEEDED_PATTERNS):
        return SnykResult("skip", message="monthly test quota exhausted")
    if any(pattern.search(text) for pattern in AUTH_FAILURE_PATTERNS):
        return SnykResult("skip", message="authentication failed")
    return SnykResult("error", message=f"Snyk exit code {returncode}: {text[:300] or 'no message'}")


def _install(
    manifest: Manifest, requirement_file: Path, scratch: Path, runner: Runner, environment: dict[str, str]
) -> tuple[Path | None, str]:
    """Create a throwaway venv with the manifest installed; return its python or the failure message."""
    venv = scratch / "venv"
    created = runner([sys.executable, "-m", "venv", str(venv)], env=environment, timeout=INSTALL_TIMEOUT_SECONDS)
    if created.returncode != 0:
        return None, f"{manifest.path}: cannot create a virtual environment: {created.stderr.strip()[:200]}"
    python = venv / "bin" / "python"
    command = [str(python), "-m", "pip", "install", "--disable-pip-version-check", "-q", "-r", str(requirement_file)]
    installed = runner(command, env=environment, timeout=INSTALL_TIMEOUT_SECONDS)
    if installed.returncode != 0:
        detail = " ".join(installed.stderr.split())[-300:]
        return None, f"{manifest.path}: dependency install failed (resolution), not a vulnerability: {detail}"
    return python, ""


def scan_manifest(
    manifest: Manifest, *, root: Path, snyk: Path, environment: dict[str, str], runner: Runner
) -> tuple[SnykResult, str]:
    """Install one manifest and run Snyk on it; return the result and an install error message (empty when fine)."""
    with tempfile.TemporaryDirectory(prefix="snyk-") as scratch_name:
        scratch = Path(scratch_name)
        requirement_file = materialize(manifest, scratch / "pyproject", root=root)
        python, failure = _install(
            manifest, requirement_file, scratch, runner, {k: v for k, v in environment.items() if k != "SNYK_TOKEN"}
        )
        if python is None:
            return SnykResult("error", message=failure), failure
        command = [
            str(snyk),
            "test",
            f"--file={requirement_file.name}",
            "--package-manager=pip",
            f"--command={python}",
            "--json",
        ]
        result = runner(command, cwd=requirement_file.parent, env=environment, timeout=SNYK_TEST_TIMEOUT_SECONDS)
        return classify(result.returncode, result.stdout, result.stderr), ""


def render_report(run: SnykRun, manifests: Sequence[Manifest]) -> str:
    """Return the Markdown report of the run."""
    lines = [
        "### Snyk Open Source",
        "",
        f"Manifests tested: {run.tested} of {len(manifests)}",
        *first_party_note(list(manifests)),
    ]
    blocking = [v for v in run.vulnerabilities if is_blocking(v)]
    listed = [v for v in run.vulnerabilities if not is_blocking(v)]
    header = ("Package", "Version", "Severity", "Snyk id", "Upgrade path")
    if blocking:
        rows = [(v.package, v.version, v.severity or "unknown", v.id, v.upgrade) for v in blocking]
        lines += ["", "**Blocking (high, critical or unknown severity)**", "", md_table(header, rows)]
    if listed:
        rows = [(v.package, v.version, v.severity, v.id, v.upgrade) for v in listed]
        lines += ["", "Reported, not blocking (medium or low)", "", md_table(header, rows)]
    lines += ["", *(f"- {note}" for note in run.notes), *(f"- ERROR: {error}" for error in run.errors)]
    if not run.vulnerabilities and not run.errors and run.tested:
        lines.append("No vulnerabilities found.")
    return "\n".join(lines)


def run_snyk(
    manifests: Sequence[Manifest],
    *,
    root: Path,
    visibility: Visibility,
    event: str,
    ref: str,
    changed_files: Collection[str],
    token: str,
    install_snyk: Callable[[], Path],
    runner: Runner = run_command,
) -> int:
    """Run Snyk per manifest; return 1 on a high/critical finding or an unexpected error, else 0."""
    manifest_paths = [manifest.path for manifest in manifests]
    if not should_run(visibility, event, changed_files, ref, manifest_paths):
        write_summary("Snyk not run: private repository, no dependency change")
        return 0
    if not token:
        warn("Snyk skipped: SNYK_TOKEN is not set")
        return 0
    snyk = install_snyk()
    environment = {**os.environ, "SNYK_TOKEN": token}
    run = SnykRun()
    for manifest in manifests:
        result, install_error = scan_manifest(manifest, root=root, snyk=snyk, environment=environment, runner=runner)
        if result.outcome == "skip":
            warn(f"Snyk skipped: {result.message}")
            break
        run.tested += 1
        if install_error or result.outcome == "error":
            run.errors.append(install_error or f"{manifest.path}: {result.message}")
        elif result.outcome == "no_project":
            run.notes.append(f"{manifest.path}: Snyk found no supported project")
        run.vulnerabilities.extend(result.vulnerabilities)
    write_summary(render_report(run, manifests))
    blocked = any(is_blocking(v) for v in run.vulnerabilities)
    return 1 if blocked or run.errors else 0
