"""Dependabot coverage check: every manifest folder is covered, every configured folder exists, entries follow D7a-D7c."""

import fnmatch
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from security_scan.common import ScanError, glob_match, md_cell, write_summary
from security_scan.config import Limitation
from security_scan.manifests import Manifest

ECOSYSTEMS = ("pip", "docker", "terraform", "github-actions")
CONFIG_PATHS = (".github/dependabot.yml", ".github/dependabot.yaml")
GROUP_NAME = "weekly"
GROUP_SCHEDULE = {"interval": "weekly", "day": "monday", "time": "06:00", "timezone": "America/Panama"}
D7_LIMIT = 1
D7_PREFIX = "deps"
GROUP_ONLY_KEYS = ("commit-message", "open-pull-requests-limit", "milestone", "pull-request-branch-name")
SECURITY_GROUP_NAME = "security"
SECURITY_GROUP = {"applies-to": "security-updates", "patterns": ["*"]}
SCAN_WORKFLOW = ".github/workflows/security-scan.yml"
_TERRAFORM_PROVIDER = re.compile(r"required_providers|^\s*provider\s+\"", re.MULTILINE)


@dataclass
class CheckResult:
    """Failures and the folders skipped as known limitations."""

    errors: list[str] = field(default_factory=list)
    known_limitations: list[str] = field(default_factory=list)


def _folder(name: str) -> str:
    return str(PurePosixPath(name).parent)


def _declares_providers(path: Path) -> bool:
    try:
        return bool(_TERRAFORM_PROVIDER.search(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError):
        return False


def discover(root: Path, tracked: Sequence[str], manifests: Sequence[Manifest]) -> dict[str, set[str]]:
    """Return, per ecosystem, the folders (``.`` is the root) that carry a manifest."""
    found: dict[str, set[str]] = {ecosystem: set() for ecosystem in ECOSYSTEMS}
    found["pip"] = {manifest.directory for manifest in manifests}
    for name in tracked:
        base = PurePosixPath(name).name
        if fnmatch.fnmatchcase(base, "Dockerfile*"):
            found["docker"].add(_folder(name))
        if base == ".terraform.lock.hcl" or (base.endswith(".tf") and _declares_providers(root / name)):
            found["terraform"].add(_folder(name))
        if name.startswith(".github/workflows/"):
            found["github-actions"].add(".")
    return found


def normalise(directory: str) -> str:
    stripped = directory.strip().strip("/")
    return stripped or "."


def validate_shape(config: dict[str, Any], source: str) -> None:
    """Raise ``ScanError`` when ``updates`` or one of its entries has a type the check cannot read."""
    updates = config.get("updates")
    if updates is None:
        return
    if not isinstance(updates, list) or not all(isinstance(entry, dict) for entry in updates):
        raise ScanError(f"{source}: 'updates' must be a list of mappings")
    for position, entry in enumerate(updates, start=1):
        label = f"{source}: update entry {position}"
        if not isinstance(entry.get("package-ecosystem"), str):
            raise ScanError(f"{label}: package-ecosystem must be a string")
        directories = entry.get("directories")
        if directories is not None and (
            not isinstance(directories, list) or not all(isinstance(item, str) for item in directories)
        ):
            raise ScanError(f"{label}: directories must be a list of strings")
        if entry.get("directory") is not None and not isinstance(entry["directory"], str):
            raise ScanError(f"{label}: directory must be a string")
        excluded = entry.get("exclude-paths")
        if excluded is not None and (not isinstance(excluded, list) or not all(isinstance(i, str) for i in excluded)):
            raise ScanError(f"{label}: exclude-paths must be a list of strings")


def load_config(root: Path) -> dict[str, Any]:
    """Read ``.github/dependabot.yml``; a missing or malformed file is an error."""
    for candidate in CONFIG_PATHS:
        path = root / candidate
        if path.is_file():
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError as error:
                raise ScanError(f"{candidate}: invalid YAML: {error}") from error
            if not isinstance(data, dict):
                raise ScanError(f"{candidate}: expected a mapping")
            validate_shape(data, candidate)
            return data
    raise ScanError("no .github/dependabot.yml found")


def entry_directories(entry: dict[str, Any]) -> list[str]:
    directories = [str(item) for item in entry.get("directories") or []]
    if entry.get("directory") is not None:
        directories.append(str(entry["directory"]))
    return [normalise(directory) for directory in directories]


def tracked_directories(tracked: Sequence[str]) -> set[str]:
    folders = {"."}
    for name in tracked:
        folders.update(str(parent) for parent in PurePosixPath(name).parents if str(parent) != ".")
    return folders


def has_security_group(entry: dict[str, Any]) -> bool:
    """Return whether the entry has a group for security updates that matches every dependency."""
    groups = entry.get("groups")
    return isinstance(groups, dict) and any(
        isinstance(group, dict) and group.get("applies-to") == "security-updates" and group.get("patterns") == ["*"]
        for group in groups.values()
    )


def _group_problems(config: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Check D7a: one multi-ecosystem group holding the schedule; return its name and the problems."""
    groups = config.get("multi-ecosystem-groups")
    if not isinstance(groups, dict) or len(groups) != 1:
        return None, ["multi-ecosystem-groups must define exactly one group (D7a)"]
    name, group = next(iter(groups.items()))
    schedule = group.get("schedule") if isinstance(group, dict) else None
    schedule = schedule if isinstance(schedule, dict) else {}
    problems = [
        f"multi-ecosystem group {name}: schedule {key} must be {expected}"
        for key, expected in GROUP_SCHEDULE.items()
        if str(schedule.get(key)) != expected
    ]
    group = group if isinstance(group, dict) else {}
    limit = group.get("open-pull-requests-limit")
    if type(limit) is not int or limit != D7_LIMIT:
        problems.append(f"multi-ecosystem group {name}: open-pull-requests-limit must be {D7_LIMIT}")
    commit = group.get("commit-message")
    if not isinstance(commit, dict) or commit.get("prefix") != D7_PREFIX:
        problems.append(f"multi-ecosystem group {name}: commit-message prefix must be {D7_PREFIX}")
    return str(name), problems


def _d7_problems(label: str, entry: dict[str, Any], group: str | None) -> list[str]:
    problems: list[str] = []
    if group is not None and entry.get("multi-ecosystem-group") != group:
        problems.append(f"{label}: multi-ecosystem-group must name the group '{group}'")
    if entry.get("patterns") != ["*"]:
        problems.append(f'{label}: patterns must be ["*"]')
    if "schedule" in entry:
        problems.append(f"{label}: schedule belongs to the multi-ecosystem group, remove it from the entry")
    if "target-branch" in entry:
        problems.append(f"{label}: target-branch must not be set (security updates need the default branch)")
    problems.extend(
        f"{label}: {key} belongs to the multi-ecosystem group, remove it from the entry (GitHub rejects it on an entry "
        "that is part of a multi-ecosystem group)"
        for key in GROUP_ONLY_KEYS
        if key in entry and entry.get("multi-ecosystem-group") is not None
    )
    groups = entry.get("groups")
    problems.extend(
        f"{label}: group '{name}' must be removed (only a security-updates group is allowed)"
        for name, value in (groups.items() if isinstance(groups, dict) else [])
        if not isinstance(value, dict) or value.get("applies-to") != "security-updates"
    )
    if not has_security_group(entry):
        problems.append(f'{label}: needs a group with applies-to: security-updates and patterns ["*"]')
    if entry.get("package-ecosystem") == "github-actions" and "." in entry_directories(entry):
        excluded = {str(path).lstrip("/") for path in entry.get("exclude-paths") or []}
        if SCAN_WORKFLOW not in excluded:
            problems.append(f"{label}: exclude-paths must contain {SCAN_WORKFLOW} (its pins are bumped centrally)")
    return problems


def _duplicate_problems(updates: Sequence[dict[str, Any]]) -> list[str]:
    positions: dict[str, list[int]] = {}
    for position, entry in enumerate(updates, start=1):
        positions.setdefault(str(entry.get("package-ecosystem")), []).append(position)
    return [
        f"{ecosystem}: update entries {' and '.join(map(str, found))} share an ecosystem; "
        "use one entry per ecosystem with all its folders in directories (D7b)"
        for ecosystem, found in positions.items()
        if len(found) > 1
    ]


def limitation_applies(item: Limitation, ecosystem: str, folder: str) -> bool:
    return item.ecosystem in ("", ecosystem) and glob_match(normalise(item.path), folder)


def check_coverage(
    config: dict[str, Any],
    discovered: dict[str, set[str]],
    tracked: Sequence[str],
    limitations: Sequence[Limitation],
) -> CheckResult:
    """Compare the configuration with the discovered folders and the D7a-D7c settings."""
    result = CheckResult()
    group, problems = _group_problems(config)
    result.errors.extend(problems)
    updates = [entry for entry in config.get("updates") or [] if isinstance(entry, dict)]
    existing = tracked_directories(tracked)
    result.errors.extend(_duplicate_problems(updates))
    covered: dict[str, list[str]] = {}
    for position, entry in enumerate(updates, start=1):
        ecosystem = str(entry.get("package-ecosystem"))
        label = f"update entry {position} ({ecosystem})"
        result.errors.extend(_d7_problems(label, entry, group))
        for directory in entry_directories(entry):
            covered.setdefault(ecosystem, []).append(directory)
            if not any(glob_match(directory, folder) for folder in existing):
                result.errors.append(f"{label}: configured directory does not exist: {directory}")
    for ecosystem in ECOSYSTEMS:
        for folder in sorted(discovered.get(ecosystem, ())):
            if any(glob_match(pattern, folder) for pattern in covered.get(ecosystem, [])):
                continue
            limitation = next((item for item in limitations if limitation_applies(item, ecosystem, folder)), None)
            if limitation:
                result.known_limitations.append(f"{ecosystem} {folder}: known limitation ({limitation.reason})")
            else:
                result.errors.append(f"{ecosystem}: folder with a manifest is not covered by dependabot.yml: {folder}")
    for item in limitations:
        if not any(
            limitation_applies(item, ecosystem, folder)
            for ecosystem, folders in discovered.items()
            for folder in folders
        ):
            result.errors.append(f"known limitation matches no manifest folder: {item.path}")
    return result


def render_report(result: CheckResult) -> str:
    """Return the Markdown report of the check."""
    lines = ["### Dependabot coverage", ""]
    lines += [f"- Error: {md_cell(error)}" for error in result.errors]
    lines += [f"- {md_cell(note)}" for note in result.known_limitations]
    if not result.errors:
        lines.append("Every manifest folder is covered and every configured directory exists.")
    return "\n".join(lines)


def run_check(
    root: Path, manifests: Sequence[Manifest], tracked: Sequence[str], limitations: Sequence[Limitation]
) -> int:
    """Run the check; return 1 when it finds any error."""
    try:
        config = load_config(root)
    except ScanError as error:
        write_summary(f"### Dependabot coverage\n\n- Error: {md_cell(str(error))}")
        return 1
    result = check_coverage(config, discover(root, tracked, manifests), tracked, limitations)
    write_summary(render_report(result))
    return 1 if result.errors else 0
