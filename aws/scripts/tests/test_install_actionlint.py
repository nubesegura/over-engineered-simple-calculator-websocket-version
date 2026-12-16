"""Offline tests of scripts/ci/install_actionlint.sh: it must install only a tarball with the pinned digest."""

from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "ci" / "install_actionlint.sh"
VERSION = "9.9.9"
TARBALL = f"actionlint_{VERSION}_linux_amd64.tar.gz"


@pytest.fixture
def release(tmp_path: Path) -> tuple[Path, str]:
    """A fake release directory with a tarball holding an ``actionlint`` file, and the tarball's SHA-256."""
    releases = tmp_path / "release"
    releases.mkdir()
    content = b"#!/bin/sh\necho fake actionlint\n"
    with tarfile.open(releases / TARBALL, "w:gz") as archive:
        info = tarfile.TarInfo("actionlint")
        info.size = len(content)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(content))
    return releases, hashlib.sha256((releases / TARBALL).read_bytes()).hexdigest()


def run_script(releases: Path, digest: str, target: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "ACTIONLINT_BASE_URL": releases.as_uri()}
    return subprocess.run(  # noqa: S603 - fixed argument list, no shell
        ["bash", str(SCRIPT), VERSION, digest, str(target)],  # noqa: S607
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


def test_correct_digest_installs(release: tuple[Path, str], tmp_path: Path) -> None:
    releases, digest = release
    target = tmp_path / "bin"
    result = run_script(releases, digest, target)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target / "actionlint").is_file()


def test_different_digest_is_refused_without_extracting(release: tuple[Path, str], tmp_path: Path) -> None:
    releases, _ = release
    target = tmp_path / "bin"
    result = run_script(releases, "0" * 64, target)
    assert result.returncode == 1
    assert "Checksum mismatch" in result.stdout
    assert not target.exists()


@pytest.mark.parametrize("digest", ["z" * 64, "A" * 64, "abc123", ""])
def test_malformed_digest_is_refused_before_download(release: tuple[Path, str], tmp_path: Path, digest: str) -> None:
    releases, _ = release
    (releases / TARBALL).unlink()  # a download attempt would fail with another message
    result = run_script(releases, digest, tmp_path / "bin")
    assert result.returncode == 1
    assert "64 lowercase hex" in result.stdout or "expected SHA-256" in result.stderr
