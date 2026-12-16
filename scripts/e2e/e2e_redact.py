"""Output of the authenticated e2e driver: every line passes through the masker before it is printed.

The masker replaces each registered secret (tokens, passwords) and anything shaped like a JWT or a 12-digit account
id. Failures are described by the exception type and the AWS error code only: messages and URLs can carry secrets.
"""

from __future__ import annotations

import re
from collections.abc import Callable

JWT = re.compile(r"eyJ[\w-]{10,}\.[\w-]+(\.[\w-]+)?")
ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
MIN_SECRET_LENGTH = 8
MASK = "***"
PASS, FAIL, SKIP, RECORD = "PASS", "FAIL", "SKIP", "RECORD"
_CODE = re.compile(r"[A-Za-z]{1,64}")


class Masker:
    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def add(self, value: str) -> None:
        """Register a value that must never be printed (values shorter than 8 characters are not secrets)."""
        if len(value) >= MIN_SECRET_LENGTH:
            self._secrets.add(value)

    def mask(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(secret, MASK)
        return ACCOUNT_ID.sub(MASK, JWT.sub(MASK, text))


def describe_error(error: Exception) -> str:
    """Exception type plus the AWS error code when there is a plain one; never the message."""
    response = getattr(error, "response", None)
    code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
    suffix = f" ({code})" if isinstance(code, str) and _CODE.fullmatch(code) else ""
    return f"{type(error).__name__}{suffix}"


class Report:
    """Collects and prints one line per check."""

    def __init__(self, masker: Masker, write: Callable[[str], None] = print) -> None:
        self._masker = masker
        self._write = write
        self.results: list[tuple[str, str, str]] = []

    def add(self, status: str, name: str, detail: str = "") -> None:
        self.results.append((status, name, detail))
        line = f"{status} {name}" + (f": {detail}" if detail else "")
        self._write(self._masker.mask(line))

    @property
    def failed(self) -> bool:
        return any(status == FAIL for status, _, _ in self.results)

    def guard(self, name: str, step: Callable[[], None]) -> None:
        """Run a step; an unexpected exception becomes one FAIL line and the next step still runs."""
        try:
            step()
        except Exception as error:  # noqa: BLE001 - reported by type and AWS code only
            self.add(FAIL, name, f"stopped by {describe_error(error)}")
