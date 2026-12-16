"""AppSync Events real-time client: subscribe to `/ops/*` and print what arrives.

Protocol (AWS AppSync Events WebSocket): connect to `wss://<realtime domain>/event/realtime`
with the subprotocols `aws-appsync-event-ws` and `header-<base64url(JSON auth header)>`; send
`connection_init`, wait for `connection_ack` (carries `connectionTimeoutMs`), then `subscribe`.
The server sends `ka` messages; silence for longer than `connectionTimeoutMs` means the connection
is dead. The Cognito auth header holds the ID token, so tokens are never printed or logged.
"""

import base64
import contextlib
import json
import math
import re
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime
from typing import Any, Protocol

from rich.console import Console

from calc_cli.common.config import CliError
from calc_cli.common.output import clean_text, operation_symbol
from calc_cli.common.ws_session import (
    CLOSE_TIMEOUT_SECONDS,
    CONNECT_TIMEOUT_SECONDS,
    MAX_MESSAGE_BYTES,
    WebsocketsConnection,
    WsClosedError,
    WsConnectError,
    WsConnection,
    WsRejectedError,
    require_secure_url,
)

CHANNEL = "/ops/*"
SUBPROTOCOL = "aws-appsync-event-ws"
HANDSHAKE_TIMEOUT_SECONDS = 10.0
DEFAULT_KEEP_ALIVE_MS = 300_000
SEEN_TX_IDS_LIMIT = 1000
MIN_KEEP_ALIVE_MS = 10_000
MAX_KEEP_ALIVE_MS = 600_000
STABLE_CONNECTION_SECONDS = 30.0
POLL_SECONDS = 1.0
MAX_RECONNECT_ATTEMPTS = 5
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_CAP_SECONDS = 16.0
_DOMAIN = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")
_DOMAIN_SUFFIX = ".amazonaws.com"
_UNKNOWN_TIME = "--:--:--"


class NotAuthorizedError(CliError):
    """The server refused the subscription (the user is not an operator)."""


class _HandshakeError(Exception):
    """The connection could not be initialised or subscribed (retryable)."""


class _MalformedEventError(Exception):
    """An event does not have the expected shape."""


def realtime_url(realtime_domain: str) -> str:
    return f"wss://{_checked_domain(realtime_domain)}/event/realtime"


def _checked_domain(domain: str) -> str:
    if not _DOMAIN.fullmatch(domain) or not domain.lower().endswith(_DOMAIN_SUFFIX):
        raise CliError("the Events API domain in the configuration is invalid")
    return domain


def auth_subprotocol(http_domain: str, id_token: str) -> str:
    """`header-<base64url JSON>` carrying the Cognito authorization for the handshake."""
    header = json.dumps({"host": _checked_domain(http_domain), "Authorization": id_token})
    return "header-" + base64.urlsafe_b64encode(header.encode()).decode().rstrip("=")


class EventsConnector(Protocol):
    def connect(self, url: str, http_domain: str, id_token: str) -> WsConnection:
        """Open a connection to the real-time endpoint.

        Raises WsRejectedError or WsConnectError.
        """


class WebsocketsEventsConnector:
    """Connector backed by the `websockets` synchronous client.

    `allow_insecure` exists only so tests can reach a loopback server; the command never sets it.
    """

    def __init__(self, allow_insecure: bool = False) -> None:
        self._allow_insecure = allow_insecure

    def connect(self, url: str, http_domain: str, id_token: str) -> WsConnection:
        if not self._allow_insecure:
            require_secure_url(url)
        from websockets.exceptions import ConnectionClosed, InvalidStatus, WebSocketException
        from websockets.sync.client import connect
        from websockets.typing import Subprotocol

        protocols = [
            Subprotocol(SUBPROTOCOL),
            Subprotocol(auth_subprotocol(http_domain, id_token)),
        ]
        try:
            raw = connect(
                url,
                subprotocols=protocols,
                open_timeout=CONNECT_TIMEOUT_SECONDS,
                close_timeout=CLOSE_TIMEOUT_SECONDS,
                max_size=MAX_MESSAGE_BYTES,
                ping_interval=None,
                legacy=True,
            )
        except InvalidStatus as error:
            if error.response.status_code in {401, 403}:
                raise WsRejectedError("the real-time endpoint rejected the credentials") from None
            raise WsConnectError("could not connect to the real-time endpoint") from None
        except (OSError, TimeoutError, WebSocketException, ValueError):
            raise WsConnectError("could not connect to the real-time endpoint") from None
        return WebsocketsConnection(raw, (ConnectionClosed,))


class OpsWatcher:
    """Subscribes to `/ops/*`, prints one line per event and reconnects when the link drops."""

    def __init__(
        self,
        connector: EventsConnector,
        realtime_domain: str,
        http_domain: str,
        get_token: Callable[[], str],
        out: Console,
        err: Console,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        max_events: int | None = None,
        max_seconds: float | None = None,
    ) -> None:
        self._connector = connector
        self._url = realtime_url(realtime_domain)
        self._http_domain = _checked_domain(http_domain)
        self._get_token = get_token
        self._out = out
        self._err = err
        self._clock = clock
        self._sleep = sleep
        self._max_events = max_events
        self._max_seconds = max_seconds
        self._counts = {"operation": 0, "session": 0, "other": 0}
        # /ops/* delivers an error twice (/ops/operations and /ops/errors) and stream retries can
        # repeat events: remember the last txIds and print each operation once.
        self._seen_tx_ids: OrderedDict[str, None] = OrderedDict()
        self._connection: WsConnection | None = None
        self._subscription_id = ""
        self._keep_alive_seconds = DEFAULT_KEEP_ALIVE_MS / 1000
        self._last_activity = 0.0
        self._opened_at = 0.0
        self._failed_attempts = 0

    def run(self) -> None:
        """Watch until Ctrl+C or a test limit (summary, return); raise CliError on failure."""
        started = self._clock()
        try:
            self._open_first()
            self._out.print(f"Watching {CHANNEL}", markup=False)
            while not self._limit_reached(started):
                self._step()
        except KeyboardInterrupt:
            pass
        except CliError:
            self._close()
            raise
        self._finish()

    def _open_first(self) -> None:
        try:
            self._open()
        except (_HandshakeError, WsClosedError, TimeoutError):
            raise CliError("the real-time endpoint did not complete the handshake") from None

    def _open(self) -> None:
        token = self._get_token()
        connection = self._connector.connect(self._url, self._http_domain, token)
        try:
            self._connection = connection
            self._handshake(connection, token)
        except BaseException:
            self._close()
            raise

    def _handshake(self, connection: WsConnection, token: str) -> None:
        connection.send(json.dumps({"type": "connection_init"}))
        ack = self._expect(connection, "connection_ack", None)
        self._keep_alive_seconds = _keep_alive_seconds(ack.get("connectionTimeoutMs"))
        self._subscription_id = str(uuid.uuid4())
        connection.send(
            json.dumps(
                {
                    "type": "subscribe",
                    "id": self._subscription_id,
                    "channel": CHANNEL,
                    "authorization": {"host": self._http_domain, "Authorization": token},
                }
            )
        )
        self._expect(connection, "subscribe_success", self._subscription_id)
        self._last_activity = self._opened_at = self._clock()

    def _expect(self, connection: WsConnection, kind: str, sub_id: str | None) -> dict[str, Any]:
        deadline = self._clock() + HANDSHAKE_TIMEOUT_SECONDS
        while (remaining := deadline - self._clock()) > 0:
            message = _parse(connection.recv(remaining))
            if message is None:
                continue
            received = message.get("type")
            if received == kind and (sub_id is None or message.get("id") == sub_id):
                return message
            if received == "subscribe_error" and message.get("id") == sub_id:
                raise _subscribe_failure(message)
            if received == "connection_error":
                raise _HandshakeError
        raise _HandshakeError

    def _limit_reached(self, started: float) -> bool:
        if self._max_events is not None and sum(self._counts.values()) >= self._max_events:
            return True
        return self._max_seconds is not None and self._clock() - started >= self._max_seconds

    def _step(self) -> None:
        connection = self._connection
        if connection is None:
            self._reconnect()
            return
        try:
            raw = connection.recv(POLL_SECONDS)
        except TimeoutError:
            if self._clock() - self._last_activity > self._keep_alive_seconds:
                self._reconnect()
            return
        except WsClosedError:
            self._reconnect()
            return
        self._last_activity = self._clock()
        if self._last_activity - self._opened_at >= STABLE_CONNECTION_SECONDS:
            self._failed_attempts = 0
        self._handle(raw)

    def _reconnect(self) -> None:
        self._close()
        # The counter resets only after a connection stayed up and received data (see `_step`), so
        # a server that accepts and drops at once still exhausts the attempts.
        while self._failed_attempts < MAX_RECONNECT_ATTEMPTS:
            delay = BACKOFF_BASE_SECONDS * 2**self._failed_attempts
            self._failed_attempts += 1
            self._sleep(min(delay, BACKOFF_CAP_SECONDS))
            try:
                self._open()
            except (WsConnectError, WsRejectedError, _HandshakeError, WsClosedError, TimeoutError):
                continue
            self._out.print("reconnected; events may have been missed", markup=False)
            return
        raise CliError(f"could not reconnect after {MAX_RECONNECT_ATTEMPTS} attempts")

    def _handle(self, raw: str) -> None:
        message = _parse(raw)
        if message is None:
            return
        kind = message.get("type")
        if kind == "data":
            for item in _event_items(message.get("event")):
                self._show_event(item)
        elif kind == "broadcast_error":
            self._err.print("warning: the service could not deliver an event", markup=False)

    def _show_event(self, item: object) -> None:
        try:
            event = json.loads(item) if isinstance(item, str) else None
            if not isinstance(event, dict):
                raise _MalformedEventError
            kind = event.get("type")
            if kind == "operation":
                line, key = _operation_line(event), "operation"
                if self._already_seen(event.get("txId")):
                    return
            elif kind == "session":
                line, key = _session_line(event), "session"
            else:
                self._counts["other"] += 1
                return
        except (ValueError, RecursionError, _MalformedEventError):
            self._counts["other"] += 1
            return
        self._counts[key] += 1
        self._out.print(line, markup=False, highlight=False, soft_wrap=True)

    def _already_seen(self, tx_id: object) -> bool:
        """True when this txId was printed recently; otherwise remember it (bounded memory)."""
        if not isinstance(tx_id, str):
            return False
        if tx_id in self._seen_tx_ids:
            return True
        self._seen_tx_ids[tx_id] = None
        if len(self._seen_tx_ids) > SEEN_TX_IDS_LIMIT:
            self._seen_tx_ids.popitem(last=False)
        return False

    def _close(self) -> None:
        connection, self._connection = self._connection, None
        if connection is not None:
            connection.close()

    def _finish(self) -> None:
        connection = self._connection
        if connection is not None:
            with contextlib.suppress(WsClosedError):
                connection.send(json.dumps({"type": "unsubscribe", "id": self._subscription_id}))
            self._close()
        total = sum(self._counts.values())
        self._out.print(
            f"Received {total} events (operation: {self._counts['operation']}, "
            f"session: {self._counts['session']}, other: {self._counts['other']})",
            markup=False,
        )


def _parse(raw: str) -> dict[str, Any] | None:
    try:
        message = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return message if isinstance(message, dict) else None


def _keep_alive_seconds(timeout_ms: object) -> float:
    if (
        isinstance(timeout_ms, bool)
        or not isinstance(timeout_ms, (int, float))
        or not math.isfinite(timeout_ms)
    ):
        return DEFAULT_KEEP_ALIVE_MS / 1000
    return min(max(timeout_ms, MIN_KEEP_ALIVE_MS), MAX_KEEP_ALIVE_MS) / 1000


def _subscribe_failure(message: dict[str, Any]) -> CliError:
    errors = message.get("errors")
    first = errors[0] if isinstance(errors, list) and errors else None
    error_type = str(first.get("errorType", "")) if isinstance(first, dict) else ""
    if "Unauthorized" in error_type:
        return NotAuthorizedError("not authorized to watch operations")
    return CliError(f"subscription rejected: {clean_text(error_type) or 'unknown error'}")


def _event_items(event: object) -> list[object]:
    """The `event` of a data message: a JSON string (or a list of them in older shapes)."""
    return list(event) if isinstance(event, list) else [event]


def _text(event: dict[str, Any], name: str) -> str:
    value = event.get(name)
    if isinstance(value, bool) or not isinstance(value, (str, int, float)) or value == "":
        raise _MalformedEventError
    return clean_text(value)


def _clock_time(event: dict[str, Any], name: str) -> str:
    value = event.get(name)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%H:%M:%S")
    except ValueError:
        return _UNKNOWN_TIME


def _operation_line(event: dict[str, Any]) -> str:
    failed = event.get("status") == "ERROR"
    outcome = _text(event, "errorCode" if failed else "result")
    symbol = operation_symbol(_text(event, "op"))
    return (
        f"{_clock_time(event, 'createdAt')} {_text(event, 'user')} {_text(event, 'transport')} "
        f"{_text(event, 'a')} {symbol} {_text(event, 'b')} = {outcome} "
        f"txId {_text(event, 'txId')}"
    )


def _session_line(event: dict[str, Any]) -> str:
    state = event.get("event")
    if state not in {"connected", "disconnected"}:
        raise _MalformedEventError
    return f"{_clock_time(event, 'ts')} {_text(event, 'user')} {state}"
