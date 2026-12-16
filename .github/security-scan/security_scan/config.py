"""Per-repository parameters: manifest exclusions and known Dependabot limitations."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from security_scan.common import ScanError

REPO_CONFIG_NAME = "repo-config.yaml"


@dataclass(frozen=True)
class Limitation:
    """A folder Dependabot cannot update, with the reason it is accepted; ``ecosystem`` empty means any."""

    path: str
    reason: str
    ecosystem: str = ""


@dataclass(frozen=True)
class RepoConfig:
    """The per-repository lists read by the checks at run time."""

    manifest_exclusions: tuple[str, ...] = ()
    dependabot_known_limitations: tuple[Limitation, ...] = ()


def parse_repo_config(raw: Any, where: str) -> RepoConfig:
    """Validate the mapping of one repository and return it."""
    if raw is None:
        return RepoConfig()
    if not isinstance(raw, dict):
        raise ScanError(f"{where}: expected a mapping")
    exclusions = raw.get("manifest_exclusions") or []
    if not isinstance(exclusions, list) or not all(isinstance(item, str) and item for item in exclusions):
        raise ScanError(f"{where}: manifest_exclusions must be a list of non-empty strings")
    limitations: list[Limitation] = []
    for index, item in enumerate(raw.get("dependabot_known_limitations") or []):
        path = item.get("path") if isinstance(item, dict) else None
        reason = item.get("reason") if isinstance(item, dict) else None
        if not isinstance(path, str) or not path or not isinstance(reason, str) or not reason.strip():
            raise ScanError(f"{where}: dependabot_known_limitations entry {index + 1} needs a path and a reason")
        ecosystem = item.get("ecosystem", "")
        if not isinstance(ecosystem, str):
            raise ScanError(f"{where}: dependabot_known_limitations entry {index + 1} has an invalid ecosystem")
        limitations.append(Limitation(path=path, reason=reason.strip(), ecosystem=ecosystem))
    return RepoConfig(tuple(exclusions), tuple(limitations))


def load_repo_config(path: Path) -> RepoConfig:
    """Read ``repo-config.yaml``; a missing file means no exclusions and no limitations."""
    if not path.is_file():
        return RepoConfig()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ScanError(f"{path}: invalid YAML: {error}") from error
    return parse_repo_config(raw, str(path))
