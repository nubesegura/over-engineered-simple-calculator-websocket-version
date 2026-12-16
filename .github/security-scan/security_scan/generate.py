"""Generate the security-scan files of one repository from the template and check a copy against the output."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from security_scan.common import ScanError, tracked_files
from security_scan.config import REPO_CONFIG_NAME, Limitation, RepoConfig, parse_repo_config
from security_scan.dependabot_check import CONFIG_PATHS, discover, limitation_applies
from security_scan.dependabot_merge import GENERATED_HEADER, merge_dependabot, read_existing
from security_scan.manifests import find_manifests

SCAN_DIR = Path(__file__).resolve().parent.parent
PACKAGE_NAME = "security_scan"
WORKFLOW_PATH = ".github/workflows/security-scan.yml"
HELPER_DIR = ".github/security-scan"
DEPENDABOT_PATH = ".github/dependabot.yml"
SHARED_FILES = ("tools.yaml", "requirements-scan.txt")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_PYTHON_VERSION = re.compile(r"3\.\d{1,2}")
_REPO_CONFIG_HEADER = "# Generated from repos.yaml of the security-scan template. Do not edit by hand.\n"


@dataclass(frozen=True)
class RepoEntry:
    """The parameters of one repository from ``repos.yaml``."""

    visibility: str
    python_version: str
    config: RepoConfig


def load_repos(path: Path) -> dict[str, RepoEntry]:
    """Read and validate ``repos.yaml``."""
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ScanError(f"cannot read {path}: {error}") from error
    repos = raw.get("repos") if isinstance(raw, dict) else None
    if not isinstance(repos, dict) or not repos:
        raise ScanError(f"{path}: expected a non-empty 'repos' mapping")
    entries: dict[str, RepoEntry] = {}
    for name, fields in repos.items():
        where = f"{path}: {name}"
        if not isinstance(fields, dict):
            raise ScanError(f"{where}: expected a mapping")
        visibility = fields.get("visibility")
        version = str(fields.get("python_version", ""))
        if visibility not in ("public", "private"):
            raise ScanError(f"{where}: visibility must be public or private")
        if not _PYTHON_VERSION.fullmatch(version):
            raise ScanError(f"{where}: python_version must look like 3.14")
        entries[str(name)] = RepoEntry(visibility, version, parse_repo_config(fields, where))
    return entries


def _fill(text: str, values: Mapping[str, str]) -> str:
    for key, value in values.items():
        text = text.replace(f"@@{key}@@", value)
    if "@@" in text:
        raise ScanError("template has an unfilled placeholder")
    return text


def render_workflow(template: str, entry: RepoEntry, rules_commit: str) -> str:
    """Fill the workflow template; only the Python version, visibility and pinned rules commit vary."""
    if not _COMMIT.fullmatch(rules_commit):
        raise ScanError("the rules commit must be a full 40-character lowercase SHA")
    values = {"PYTHON_VERSION": entry.python_version, "VISIBILITY": entry.visibility, "RULES_COMMIT": rules_commit}
    return _fill(template, values)


def _limitation_data(item: Limitation) -> dict[str, str]:
    data = {"path": item.path, "reason": item.reason}
    if item.ecosystem:
        data["ecosystem"] = item.ecosystem
    return data


def render_repo_config(config: RepoConfig) -> str:
    """Return the per-repository lists the helpers read at run time."""
    data = {
        "manifest_exclusions": list(config.manifest_exclusions),
        "dependabot_known_limitations": [_limitation_data(item) for item in config.dependabot_known_limitations],
    }
    return _REPO_CONFIG_HEADER + yaml.safe_dump(data, sort_keys=False, default_flow_style=False, width=120)


def _package_files(scan_dir: Path) -> dict[str, bytes]:
    package = scan_dir / PACKAGE_NAME
    files = {}
    for path in sorted(package.rglob("*")):
        if path.is_file() and path.suffix == ".py" and "__pycache__" not in path.parts:
            files[f"{HELPER_DIR}/{PACKAGE_NAME}/{path.relative_to(package).as_posix()}"] = path.read_bytes()
    return files


def generate_files(entry: RepoEntry, rules_commit: str, scan_dir: Path = SCAN_DIR) -> dict[str, bytes]:
    """Return every generated file of one repository: relative path to bytes."""
    workflow = render_workflow((scan_dir / "security-scan.yml.tmpl").read_text(encoding="utf-8"), entry, rules_commit)
    files = {WORKFLOW_PATH: workflow.encode("utf-8")}
    files.update(_package_files(scan_dir))
    for name in SHARED_FILES:
        files[f"{HELPER_DIR}/{name}"] = (scan_dir / name).read_bytes()
    files[f"{HELPER_DIR}/{REPO_CONFIG_NAME}"] = render_repo_config(entry.config).encode("utf-8")
    return files


def write_files(files: Mapping[str, bytes], target: Path) -> None:
    """Write the generated files into the target repository folder."""
    for name, content in files.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def check_files(files: Mapping[str, bytes], target: Path) -> list[str]:
    """Return the differences between the generated files and the copy in the target (empty when identical)."""
    differences: list[str] = []
    for name, content in sorted(files.items()):
        path = target / name
        if not path.is_file():
            differences.append(f"missing: {name}")
        elif path.read_bytes() != content:
            differences.append(f"differs: {name}")
    package = target / HELPER_DIR / PACKAGE_NAME
    if package.is_dir():
        for path in sorted(package.rglob("*")):
            name = path.relative_to(target).as_posix()
            if path.is_file() and "__pycache__" not in path.parts and name not in files:
                differences.append(f"unexpected: {name}")
    return differences


def render_dependabot(folders: Mapping[str, Sequence[str]]) -> str:
    """Render a D7a-D7c-compliant ``dependabot.yml``: the merge of an empty file, so both paths give the same bytes."""
    text, _ = merge_dependabot(f"{GENERATED_HEADER}\nversion: 2\nupdates:\n", folders, [])
    return text


def dependabot_for(target: Path, entry: RepoEntry, notes: list[str] | None = None) -> str:
    """Render the Dependabot file for ``target`` (merging an existing one) and return its text."""
    existing = read_existing(target, CONFIG_PATHS)
    return build_dependabot(target, entry, existing[1] if existing else None, notes)


def build_dependabot(target: Path, entry: RepoEntry, existing: str | None, notes: list[str] | None = None) -> str:
    """Render the Dependabot file for ``target``, leaving out the known limitations.

    A given ``existing`` text is merged, not replaced: see ``merge_dependabot``. Notes about stale directories go to
    ``notes``.
    """
    tracked = tracked_files(target)
    manifests = find_manifests(target, entry.config.manifest_exclusions)
    limitations = entry.config.dependabot_known_limitations
    folders = {
        ecosystem: [
            folder
            for folder in sorted(found)
            if not any(limitation_applies(item, ecosystem, folder) for item in limitations)
        ]
        for ecosystem, found in discover(target, tracked, manifests).items()
    }
    if existing is None:
        return render_dependabot(folders)
    text, stale = merge_dependabot(existing, folders, tracked)
    if notes is not None:
        notes.extend(stale)
    return text


def run_generate(
    *,
    repo: str,
    target: Path,
    rules_commit: str,
    check: bool,
    dependabot: bool,
    repos_file: Path | None = None,
    scan_dir: Path = SCAN_DIR,
) -> int:
    """Generate or check the files of one repository; return 1 when ``--check`` finds differences."""
    repos = load_repos(repos_file or scan_dir / "repos.yaml")
    if repo not in repos:
        raise ScanError(f"{repo} is not listed in repos.yaml")
    files = generate_files(repos[repo], rules_commit, scan_dir)
    if check:
        differences = check_files(files, target)
        for difference in differences:
            print(difference)
        if differences:
            print(
                f"{repo}: the security-scan copy drifted from the template; regenerate it from the pinned rules commit"
            )
        return 1 if differences else 0
    write_files(files, target)
    print(f"{repo}: wrote {len(files)} files")
    if dependabot:
        notes: list[str] = []
        existing = read_existing(target, CONFIG_PATHS)
        text = build_dependabot(target, repos[repo], existing[1] if existing else None, notes)
        path = existing[0] if existing else target / DEPENDABOT_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"{repo}: wrote {path.relative_to(target).as_posix()}")
        for note in notes:
            print(f"{repo}: stale, not removed: {note}")
    return 0
