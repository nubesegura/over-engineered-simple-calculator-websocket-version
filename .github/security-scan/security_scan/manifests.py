"""Find the Python dependency manifests of a repository (git-tracked files only)."""

import fnmatch
import re
import tomllib
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from security_scan.common import Runner, ScanError, glob_match, run_command, tracked_files, write_summary

Kind = Literal["requirements", "pyproject"]

# The pinned scan tools are updated centrally in the rules repository, not scanned in each repository.
SCAN_TOOLS_REQUIREMENTS = ".github/security-scan/requirements-scan.txt"


@dataclass(frozen=True, order=True)
class Manifest:
    """One dependency file: its path from the repository root, its kind and its folder (``.`` for the root).

    ``first_party`` lists the declared dependencies (normalized names) that are packages of the same repository;
    they are left out of the audits because they are not published.
    """

    path: str
    kind: Kind
    directory: str
    first_party: tuple[str, ...] = ()


def is_requirements_name(path: str) -> bool:
    """Return True for ``requirements*.txt`` files."""
    return fnmatch.fnmatchcase(PurePosixPath(path).name, "requirements*.txt")


def is_dependency_file(path: str) -> bool:
    """Return True for any file name that can carry Python dependencies (used for private-repository gating).

    The generated scan-tools requirements are not a dependency change of the repository.
    """
    if path == SCAN_TOOLS_REQUIREMENTS:
        return False
    return is_requirements_name(path) or PurePosixPath(path).name == "pyproject.toml"


def normalize_name(requirement: str) -> str:
    """Return the normalized distribution name of a requirement string (PEP 503)."""
    match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement.strip())
    return re.sub(r"[-_.]+", "-", match.group(0)).lower() if match else ""


def _read_pyproject(pyproject: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ScanError(f"{pyproject}: cannot read pyproject.toml: {error}") from error


def declared_dependencies(pyproject: Path) -> list[str]:
    """Return ``[project].dependencies`` of a pyproject file (empty when absent)."""
    dependencies = _read_pyproject(pyproject).get("project", {}).get("dependencies", [])
    if not isinstance(dependencies, list) or not all(isinstance(item, str) for item in dependencies):
        raise ScanError(f"{pyproject}: [project].dependencies must be a list of strings")
    return list(dependencies)


def _candidates(root: Path, runner: Runner) -> list[Manifest]:
    names = [name for name in tracked_files(root, runner) if name != SCAN_TOOLS_REQUIREMENTS]
    pyprojects = [name for name in names if PurePosixPath(name).name == "pyproject.toml"]
    projects = {
        normalize_name(str(_read_pyproject(root / name).get("project", {}).get("name", ""))) for name in pyprojects
    } - {""}
    found: list[Manifest] = []
    for name in names:
        directory = str(PurePosixPath(name).parent)
        if is_requirements_name(name):
            found.append(Manifest(name, "requirements", directory))
        elif name in pyprojects:
            dependencies = declared_dependencies(root / name)
            if dependencies:
                skipped = tuple(sorted({normalize_name(item) for item in dependencies} & projects))
                found.append(Manifest(name, "pyproject", directory, skipped))
    return sorted(found)


def find_manifests(root: Path, exclusions: Collection[str], runner: Runner = run_command) -> list[Manifest]:
    """Return the sorted manifests of ``root`` minus the exclusions; an exclusion that matches nothing is an error."""
    candidates = _candidates(root, runner)
    stale = sorted(
        pattern for pattern in exclusions if not any(glob_match(pattern, manifest.path) for manifest in candidates)
    )
    if stale:
        raise ScanError("manifest exclusions match no manifest: " + ", ".join(stale))
    return [m for m in candidates if not any(glob_match(pattern, m.path) for pattern in exclusions)]


def materialize(manifest: Manifest, dest: Path, *, root: Path) -> Path:
    """Return a requirements file for the manifest: the file itself, or for pyproject a copy in ``dest``."""
    if manifest.kind == "requirements":
        return root / manifest.path
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / "requirements.txt"
    dependencies = [
        item for item in declared_dependencies(root / manifest.path) if normalize_name(item) not in manifest.first_party
    ]
    target.write_text("".join(f"{item}\n" for item in dependencies), encoding="utf-8", newline="\n")
    return target


def render_listing(manifests: list[Manifest]) -> str:
    """Return the Markdown listing written to the job summary."""
    if not manifests:
        return "### Python dependency manifests\n\nNone found."
    lines = [f"- `{manifest.path}` ({manifest.kind})" for manifest in manifests]
    return "\n".join(["### Python dependency manifests", "", *lines, *first_party_note(manifests)])


def report_manifests(manifests: list[Manifest]) -> None:
    """Print one path per line and write the listing to the job summary."""
    for manifest in manifests:
        print(manifest.path)
    write_summary(render_listing(manifests))


def first_party_note(manifests: list[Manifest]) -> list[str]:
    """Return summary lines naming the first-party dependencies that were skipped."""
    return [
        f"- first-party, skipped: `{name}` (declared in `{manifest.path}`)"
        for manifest in manifests
        for name in manifest.first_party
    ]
