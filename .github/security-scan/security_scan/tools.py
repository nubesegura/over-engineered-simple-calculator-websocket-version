"""Download the pinned binaries (gitleaks, Snyk CLI) and verify their SHA-256 before use."""

import hashlib
import os
import tarfile
import tempfile
import urllib.request
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, cast

import yaml

from security_scan.common import ScanError

TOOLS_FILE = "tools.yaml"
DOWNLOAD_TIMEOUT_SECONDS = 120
MAX_DOWNLOAD_BYTES = 400 * 1024 * 1024
_CHUNK = 1024 * 1024

Opener = Callable[[str], AbstractContextManager[IO[bytes]]]


@dataclass(frozen=True)
class Tool:
    """A pinned binary: version, linux x64 download URL, SHA-256 of the download and the archive member to extract."""

    name: str
    version: str
    url: str
    sha256: str
    member: str = ""


def load_tools(path: Path) -> dict[str, Tool]:
    """Read ``tools.yaml`` and validate every entry."""
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise ScanError(f"cannot read {path}: {error}") from error
    if not isinstance(raw, dict):
        raise ScanError(f"{path}: expected a mapping of tools")
    tools: dict[str, Tool] = {}
    for name, entry in raw.items():
        fields = entry if isinstance(entry, dict) else {}
        sha = str(fields.get("sha256", ""))
        url = str(fields.get("url", ""))
        if len(sha) != 64 or set(sha) - set("0123456789abcdef") or not url.startswith("https://"):
            raise ScanError(f"{path}: tool {name} needs an https url and a lowercase hex sha256")
        tools[str(name)] = Tool(str(name), str(fields.get("version", "")), url, sha, str(fields.get("member", "")))
    return tools


def _open_url(url: str) -> AbstractContextManager[IO[bytes]]:
    return cast(AbstractContextManager[IO[bytes]], urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT_SECONDS))


def fetch_tool(tool: Tool, dest_dir: Path, opener: Opener = _open_url) -> Path:
    """Download the tool, verify the checksum (a mismatch fails) and return the path of the executable."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    with tempfile.TemporaryFile() as download:
        with opener(tool.url) as response:
            while chunk := response.read(_CHUNK):
                size += len(chunk)
                if size > MAX_DOWNLOAD_BYTES:
                    raise ScanError(f"{tool.name}: download is larger than {MAX_DOWNLOAD_BYTES} bytes")
                digest.update(chunk)
                download.write(chunk)
        if digest.hexdigest() != tool.sha256:
            raise ScanError(
                f"{tool.name} {tool.version}: SHA-256 mismatch, expected {tool.sha256}, got {digest.hexdigest()}"
            )
        download.seek(0)
        content = _extract(tool, download) if tool.member else download.read()
    target = dest_dir / tool.name
    target.write_bytes(content)
    os.chmod(target, 0o755)
    return target


def _extract(tool: Tool, archive: IO[bytes]) -> bytes:
    try:
        with tarfile.open(fileobj=archive, mode="r:gz") as bundle:
            member = bundle.extractfile(tool.member)
            if member is None:
                raise ScanError(f"{tool.name}: {tool.member} is not a file in the archive")
            return member.read()
    except (tarfile.TarError, KeyError) as error:
        raise ScanError(f"{tool.name}: cannot extract {tool.member}: {error}") from error
