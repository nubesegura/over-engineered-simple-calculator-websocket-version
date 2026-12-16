"""The one reader of the `Sec-WebSocket-Protocol` header of a WebSocket upgrade.

A browser cannot set headers on a WebSocket, so the web page offers two subprotocols: the marker
`oecalc.v1` and one `token.<id token>` entry. The authorizer and the `$connect` handler both read the
header through `parse_offered_subprotocols`; neither has parsing code of its own. The functions never
log the header and never echo anything but the marker.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

HEADER_NAME: Final = "Sec-WebSocket-Protocol"
MARKER: Final = "oecalc.v1"
TOKEN_PREFIX: Final = "token."  # noqa: S105 - the name of the entry, not a credential
MAX_TOKEN_CHARS: Final = 8192
# Response header of a successful `$connect` for a client that offered the marker.
ECHO_HEADERS: Final = {HEADER_NAME: MARKER}

# The longest accepted value is the marker, a separator and the token entry; anything longer is refused
# before it is split, so a hostile header costs no work.
_MAX_VALUE_CHARS = len(MARKER) + len(TOKEN_PREFIX) + MAX_TOKEN_CHARS + 16
_TOKEN_PATTERN = re.compile(rf"[A-Za-z0-9_.-]{{1,{MAX_TOKEN_CHARS}}}")


class SubprotocolVerdict(StrEnum):
    """`ok` and `absent` are not refusals; the other values are the reason codes of a refusal."""

    OK = "ok"
    ABSENT = "absent"
    MISSING_TOKEN = "missing_token"  # noqa: S105 - a reason code, not a credential
    BAD_SUBPROTOCOL = "bad_subprotocol"


@dataclass(frozen=True)
class OfferedSubprotocols:
    """What a client offered: `present` is False when the header is missing altogether."""

    present: bool
    marker_offered: bool
    verdict: SubprotocolVerdict
    token: str | None = field(default=None, repr=False)  # a credential: never in a repr or a log line


_PADDING: Final = " \t"  # optional whitespace of an HTTP list: no other character is trimmed
_MISSING: Final = object()
_ABSENT = OfferedSubprotocols(present=False, marker_offered=False, verdict=SubprotocolVerdict.ABSENT)


def parse_offered_subprotocols(headers: Any) -> OfferedSubprotocols:
    """Read the header from the event `headers` (name matched case-insensitively) and apply the shape rule.

    The shape is exactly the marker once plus at most one `token.<token>` entry (1 to 8192 characters of
    `[A-Za-z0-9_.-]`) and nothing else. A marker alone is `missing_token`; any other deviation is
    `bad_subprotocol`.
    """
    value = _header_value(headers)
    if value is _MISSING:
        return _ABSENT
    if not isinstance(value, str):
        return OfferedSubprotocols(present=True, marker_offered=False, verdict=SubprotocolVerdict.BAD_SUBPROTOCOL)
    if len(value) > _MAX_VALUE_CHARS:
        return OfferedSubprotocols(
            present=True,
            marker_offered=_marker_in_prefix(value),
            verdict=SubprotocolVerdict.BAD_SUBPROTOCOL,
        )
    entries = [entry.strip(_PADDING) for entry in value.split(",")]
    marker_offered = MARKER in entries
    tokens = [entry for entry in entries if entry.startswith(TOKEN_PREFIX)]
    if entries.count(MARKER) != 1 or len(tokens) > 1 or len(entries) != 1 + len(tokens):
        return OfferedSubprotocols(
            present=True, marker_offered=marker_offered, verdict=SubprotocolVerdict.BAD_SUBPROTOCOL
        )
    if not tokens:
        return OfferedSubprotocols(present=True, marker_offered=True, verdict=SubprotocolVerdict.MISSING_TOKEN)
    token = tokens[0][len(TOKEN_PREFIX) :]
    if _TOKEN_PATTERN.fullmatch(token) is None:
        return OfferedSubprotocols(present=True, marker_offered=True, verdict=SubprotocolVerdict.BAD_SUBPROTOCOL)
    return OfferedSubprotocols(present=True, marker_offered=True, verdict=SubprotocolVerdict.OK, token=token)


def _header_value(headers: Any) -> object:
    if not isinstance(headers, Mapping):
        return _MISSING
    for name, value in headers.items():
        if str(name).lower() == HEADER_NAME.lower():
            return value
    return _MISSING


def _marker_in_prefix(value: str) -> bool:
    """Whether the first two entries of an oversized value hold the marker (the rest is never split)."""
    return MARKER in [entry.strip(_PADDING) for entry in value.split(",", 2)[:2]]
