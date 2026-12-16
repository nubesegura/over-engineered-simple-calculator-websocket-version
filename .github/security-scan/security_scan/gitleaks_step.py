"""gitleaks step: run the pinned binary with redaction and report file, line, commit and rule only."""

import json
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from security_scan.common import Runner, ScanError, md_table, run_command, write_summary

GITLEAKS_TIMEOUT_SECONDS = 900
LEAKS_FOUND = 1


def build_command(binary: Path, root: Path, report: Path, log_opts: str | None, config: Path | None) -> list[str]:
    """Return the gitleaks command; ``--redact`` is always present."""
    command = [str(binary), "git", "--redact", "--no-banner", "--report-format", "json", "--report-path", str(report)]
    if log_opts:
        command.append(f"--log-opts={log_opts}")
    if config is not None:
        command += ["--config", str(config)]
    return [*command, str(root)]


def read_findings(report: Path) -> list[tuple[str, str, str, str]]:
    """Return (file, line, commit, rule id) of every finding; the secret and match fields are never read."""
    try:
        data: Any = json.loads(report.read_text(encoding="utf-8")) if report.stat().st_size else []
    except (OSError, json.JSONDecodeError) as error:
        raise ScanError(f"cannot read the gitleaks report: {error}") from error
    if not isinstance(data, list):
        raise ScanError("the gitleaks report is not a list")
    return [
        (str(item.get("File")), str(item.get("StartLine")), str(item.get("Commit"))[:12], str(item.get("RuleID")))
        for item in data
        if isinstance(item, dict)
    ]


def render_report(findings: Sequence[tuple[str, str, str, str]], scope: str) -> str:
    """Return the Markdown report; values of the secrets are not part of it."""
    lines = ["### gitleaks", "", f"Scope: {scope}"]
    if findings:
        lines += ["", md_table(("File", "Line", "Commit", "Rule"), findings)]
    else:
        lines += ["", "No secrets found."]
    return "\n".join(lines)


def run_gitleaks(
    *, binary: Path, root: Path, log_opts: str | None, config: Path | None, runner: Runner = run_command
) -> int:
    """Scan the range; return 1 on findings or when gitleaks itself fails."""
    scope = f"`{log_opts}`" if log_opts else "full history"
    with tempfile.TemporaryDirectory(prefix="gitleaks-") as scratch:
        report = Path(scratch) / "report.json"
        command = build_command(binary, root, report, log_opts, config if config and config.is_file() else None)
        result = runner(command, timeout=GITLEAKS_TIMEOUT_SECONDS)
        if result.returncode not in (0, LEAKS_FOUND):
            tail = " ".join(result.stderr.split())[-300:]
            write_summary(f"### gitleaks\n\ngitleaks failed with exit code {result.returncode}: {tail}")
            return 1
        findings = read_findings(report)
    write_summary(render_report(findings, scope))
    return 1 if findings or result.returncode == LEAKS_FOUND else 0
