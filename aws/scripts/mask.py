"""Masking for the public job logs.

Every identifier read at run time (ARNs, bucket names, certificate host, Cognito ids, account ids, outputs) is
registered here first: the runner then hides it in every later log line. ``GITHUB_OUTPUT`` and the job summary
refuse any text that holds a registered value or looks like an account id or an ARN; annotations are sanitized.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TextIO

from iac_common import ScriptError

REDACTED = "***"
_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
_ARN = re.compile(r"arn:aws[a-z-]*:\S+")
_OUTPUT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_LEVELS = frozenset({"notice", "warning", "error"})


class Masker:
    """Registry of masked values and the only writer of outputs, summaries and annotations."""

    def __init__(self, *, out: TextIO | None = None, environ: Mapping[str, str]) -> None:
        self._out = sys.stdout if out is None else out
        self._environ = environ
        self._values: list[str] = []

    def mask(self, value: str) -> None:
        """Emit ``::add-mask::`` once for a value; empty values are ignored."""
        if not value or value in self._values:
            return
        if "\n" in value or "\r" in value:
            raise ScriptError("a multi-line value cannot be masked")
        self._values.append(value)
        self._out.write(f"::add-mask::{value.replace('%', '%25')}\n")
        self._out.flush()

    def _is_sensitive(self, text: str) -> bool:
        return (
            any(value in text for value in self._values)
            or _ACCOUNT_ID.search(text) is not None
            or _ARN.search(text) is not None
        )

    def sanitize(self, text: str) -> str:
        """Replace registered values, account ids and ARNs."""
        for value in sorted(self._values, key=len, reverse=True):
            text = text.replace(value, REDACTED)
        return _ARN.sub(REDACTED, _ACCOUNT_ID.sub(REDACTED, text))

    def annotate(self, level: str, message: str) -> None:
        """Print a sanitized single-line annotation."""
        if level not in _LEVELS:
            raise ScriptError("annotation level must be notice, warning or error")
        line = " ".join(self.sanitize(message).split())
        self._out.write(f"::{level}::{line}\n")
        self._out.flush()

    def write_output(self, name: str, value: str) -> None:
        """Append ``name=value`` to ``GITHUB_OUTPUT``; refuse ids and multi-line values."""
        if _OUTPUT_NAME.fullmatch(name) is None:
            raise ScriptError("invalid output name")
        if "\n" in value or "\r" in value:
            raise ScriptError(f"output '{name}' must be a single line")
        self._append("GITHUB_OUTPUT", f"{name}={value}", f"output '{name}'")

    def write_summary(self, text: str) -> None:
        """Append a line to the job summary; refuse ids."""
        self._append("GITHUB_STEP_SUMMARY", text, "job summary")

    def _append(self, variable: str, line: str, label: str) -> None:
        path = self._environ.get(variable)
        if not path:
            raise ScriptError(f"{variable} is not set")
        if self._is_sensitive(line):
            raise ScriptError(f"{label} refused: it holds an identifier")
        with Path(path).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
