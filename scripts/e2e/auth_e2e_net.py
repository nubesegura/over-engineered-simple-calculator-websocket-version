"""Network transports of the authenticated e2e driver (GraphQL over HTTPS, WebSocket); both are injectable."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from typing import Any, Protocol

TIMEOUT_SECONDS = 15.0
MAX_BODY_BYTES = 1_000_000

# The library logs the handshake headers, token included, at DEBUG; keep it quiet whatever the root level is.
logging.getLogger("websockets").setLevel(logging.WARNING)


class Refused(Exception):
    """The WebSocket upgrade was answered with an HTTP status instead of 101."""

    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status


class Socket(Protocol):
    def send(self, message: str) -> None: ...

    def recv(self, timeout: float) -> str:
        """Next message; raises TimeoutError when none arrives in time."""
        ...


# (url, extra headers, subprotocols) -> open socket; raises Refused on an HTTP answer to the upgrade.
Connector = Callable[[str, Mapping[str, str], Sequence[str]], AbstractContextManager[Socket]]
# (url, headers, JSON payload) -> (HTTP status, decoded JSON body or {} when it is not a JSON object).
GraphQlPost = Callable[[str, Mapping[str, str], dict[str, Any]], tuple[int, dict[str, Any]]]


def decode_body(raw: bytes) -> dict[str, Any]:
    try:
        body = json.loads(raw)
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def https_post(
    url: str, headers: Mapping[str, str], payload: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    """POST JSON; an HTTP error status is a normal answer here (refusals are what the driver checks)."""
    if not url.startswith("https://"):
        raise ValueError("only https URLs are allowed")
    request = urllib.request.Request(
        url, json.dumps(payload).encode(), dict(headers), method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return int(response.status), decode_body(response.read(MAX_BODY_BYTES))
    except urllib.error.HTTPError as error:
        return error.code, decode_body(error.read(MAX_BODY_BYTES))


class _Adapter:
    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def send(self, message: str) -> None:
        self._connection.send(message)

    def recv(self, timeout: float) -> str:
        return str(self._connection.recv(timeout=timeout))


@contextmanager
def websockets_connector(
    url: str, headers: Mapping[str, str], subprotocols: Sequence[str]
) -> Iterator[Socket]:
    from websockets.exceptions import InvalidStatus
    from websockets.sync.client import connect
    from websockets.typing import Subprotocol

    try:
        with connect(
            url,
            additional_headers=dict(headers),
            subprotocols=[Subprotocol(item) for item in subprotocols],
            open_timeout=TIMEOUT_SECONDS,
            ping_interval=None,
            legacy=True,  # same client mode as calc_cli
        ) as connection:
            yield _Adapter(connection)
    except InvalidStatus as error:
        raise Refused(error.response.status_code) from None
