"""Strict parse of the WebSocket custom domain URL (`wss://wss.<domain>`), shared by the e2e scripts."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

HOST_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_MESSAGE = "expected wss://<host>[/path] without userinfo, port, query, fragment or trailing dot (IDN: use punycode)"


def split_ws_url(url: str) -> tuple[str, str]:
    """Strict parse of wss://<host>[/path]: no userinfo, port (not even :0), query, fragment or trailing dot."""
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        raise ValueError(_MESSAGE) from None
    host = parts.hostname or ""
    if (
        parts.scheme != "wss"
        or not HOST_RE.match(host)
        or parts.username is not None
        or parts.password is not None
        or "@" in parts.netloc
        or ":" in parts.netloc
        or port is not None
        or "?" in url
        or "#" in url
    ):
        raise ValueError(_MESSAGE)
    return host.lower(), parts.path or "/"


def split_custom_ws_url(url: str, allow_path: bool = True) -> tuple[str, str]:
    """The custom domain URL: a strict wss URL whose host starts with `wss.` and is not an amazonaws.com host."""
    host, path = split_ws_url(url)
    if (
        not host.startswith("wss.")
        or host == "amazonaws.com"
        or host.endswith(".amazonaws.com")
        or (not allow_path and path != "/")
    ):
        raise ValueError("expected a custom wss://wss.<domain> URL (not an amazonaws.com host)")
    return host, path
