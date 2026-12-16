"""Shared helpers: the error type, glob matching, command execution and the job summary."""

import html
import os
import re
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Protocol

DEFAULT_TIMEOUT_SECONDS = 300
_HTML = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
_MARKDOWN_CONTROL = frozenset("\\[]()*_`!#|")


class ScanError(Exception):
    """A check cannot give a verdict or its input is invalid; the step fails with the message."""


class Runner(Protocol):
    """Runs a command and returns its result; replaced by a stub in tests."""

    def __call__(
        self,
        args: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
    ) -> "subprocess.CompletedProcess[str]": ...


def run_command(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> "subprocess.CompletedProcess[str]":
    """Run a command with captured output; a timeout is reported as exit code 124 so callers can classify it."""
    try:
        return subprocess.run(
            list(args),
            cwd=cwd,
            env=None if env is None else dict(env),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(args), 124, "", f"command timed out after {timeout} s")
    except FileNotFoundError as error:
        raise ScanError(f"command not found: {args[0]}") from error


def glob_match(pattern: str, path: str) -> bool:
    """Match a posix path: ``*`` and ``?`` stay inside one segment, ``**`` crosses segments."""
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.fullmatch("".join(parts), path) is not None


def tracked_files(root: Path, runner: Runner = run_command) -> list[str]:
    """Return the git-tracked files of ``root`` that exist on disk, as sorted posix paths."""
    result = runner(["git", "-C", str(root), "ls-files", "-z"])
    if result.returncode != 0:
        raise ScanError(f"git ls-files failed in {root}: {result.stderr.strip()[:300]}")
    names = [name for name in result.stdout.split("\0") if name]
    return sorted(name for name in names if (root / name).is_file())


def git_toplevel(start: Path, runner: Runner = run_command) -> Path:
    """Return the top-level folder of the git work tree that contains ``start``."""
    result = runner(["git", "-C", str(start), "rev-parse", "--show-toplevel"])
    if result.returncode != 0:
        raise ScanError(f"{start} is not inside a git work tree")
    return Path(result.stdout.strip())


def md_cell(value: str) -> str:
    """Make text safe for one Markdown table cell: one line, no raw HTML and no active Markdown."""
    flat = " ".join(value.split())
    return "".join(_HTML.get(char) or (f"\\{char}" if char in _MARKDOWN_CONTROL else char) for char in flat)


def md_table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """Render a Markdown table; every cell is neutralised."""
    lines = [f"| {' | '.join(header)} |", f"|{'---|' * len(header)}"]
    lines.extend(f"| {' | '.join(md_cell(cell) for cell in row)} |" for row in rows)
    return "\n".join(lines)


def write_summary(text: str) -> None:
    """Print the text to the log and append it to the job summary when ``GITHUB_STEP_SUMMARY`` is set."""
    print(text)
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(text + "\n")


def warn(message: str) -> None:
    """Write a visible workflow warning and the same text to the job summary."""
    one_line = " ".join(message.split())
    escaped = one_line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::warning::{escaped}")
    write_summary(f"> **Warning:** {html.escape(one_line, quote=False)}")
