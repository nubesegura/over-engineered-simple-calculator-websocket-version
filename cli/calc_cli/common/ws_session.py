"""Live calculation session over an API Gateway WebSocket (injectable transport)."""

import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

from calc_core.domain import ids
from calc_core.domain.expression import parse_expression
from calc_core.transport.subprotocol import MARKER
from rich.console import Console

from calc_cli.common.config import CliError
from calc_cli.common.output import clean_text, print_calculation

REPLY_TIMEOUT_SECONDS = 15.0
HEARTBEAT_SECONDS = 300.0
CONNECT_TIMEOUT_SECONDS = 10.0
CLOSE_TIMEOUT_SECONDS = 5.0
MAX_MESSAGE_BYTES = 65_536
_REJECTED_STATUSES = {401, 403}

# The library logs handshake details at DEBUG; keep it quiet so headers never reach a log.
logging.getLogger("websockets").setLevel(logging.WARNING)


class WsRejectedError(CliError):
    """The handshake was refused (HTTP 401 or 403)."""


class WsConnectError(CliError):
    """The endpoint could not be reached."""


def require_secure_url(url: str) -> None:
    """Fail closed: the ID token travels in a header, so only `wss://` is acceptable."""
    if not url.lower().startswith("wss://"):
        raise CliError("the WebSocket URL must use wss://")


class WsClosedError(Exception):
    """The connection is closed (by the server or the network)."""


class WsConnection(Protocol):
    def send(self, text: str) -> None: ...

    def recv(self, timeout: float) -> str:
        """Return the next text message; raise TimeoutError or WsClosedError."""

    def close(self) -> None: ...


class WsConnector(Protocol):
    def connect(self, url: str, id_token: str) -> WsConnection:
        """Open a connection sending `Authorization: <id token>` and offering `oecalc.v1`.

        Raises WsRejectedError or WsConnectError.
        """


class WebsocketsConnection:
    def __init__(self, raw: Any, closed_errors: tuple[type[Exception], ...]) -> None:
        self._raw = raw
        self._closed_errors = closed_errors

    def send(self, text: str) -> None:
        try:
            self._raw.send(text)
        except self._closed_errors:
            raise WsClosedError from None

    def recv(self, timeout: float) -> str:
        try:
            message = self._raw.recv(timeout=timeout)
        except self._closed_errors:
            raise WsClosedError from None
        return message if isinstance(message, str) else message.decode("utf-8", "replace")

    def close(self) -> None:
        try:
            self._raw.close()
        except Exception:  # best effort: nothing useful to do when closing fails
            return


class WebsocketsConnector:
    """Connector backed by the `websockets` synchronous client.

    `allow_insecure` exists only so tests can reach a loopback server; the command never sets it.
    """

    def __init__(self, allow_insecure: bool = False) -> None:
        self._allow_insecure = allow_insecure

    def connect(self, url: str, id_token: str) -> WsConnection:
        if not self._allow_insecure:
            require_secure_url(url)
        from websockets.exceptions import ConnectionClosed, InvalidStatus, WebSocketException
        from websockets.sync.client import connect
        from websockets.typing import Subprotocol

        try:
            raw = connect(
                url,
                additional_headers={"Authorization": id_token},
                # Without the marker the production API answers 401 before the authorizer runs.
                subprotocols=[Subprotocol(MARKER)],
                open_timeout=CONNECT_TIMEOUT_SECONDS,
                close_timeout=CLOSE_TIMEOUT_SECONDS,
                max_size=MAX_MESSAGE_BYTES,
                ping_interval=None,
                legacy=True,
            )
        except InvalidStatus as error:
            if error.response.status_code in _REJECTED_STATUSES:
                raise WsRejectedError("session rejected") from None
            raise WsConnectError("could not connect to the WebSocket endpoint") from None
        except (OSError, TimeoutError, WebSocketException, ValueError):
            raise WsConnectError("could not connect to the WebSocket endpoint") from None
        return WebsocketsConnection(raw, (ConnectionClosed,))


class Session:
    """One user session: sends calculations, prints replies, keeps the connection alive."""

    def __init__(
        self,
        connector: WsConnector,
        url: str,
        get_token: Callable[[], str],
        out: Console,
        err: Console,
        heartbeat_seconds: float = HEARTBEAT_SECONDS,
        reply_timeout: float = REPLY_TIMEOUT_SECONDS,
    ) -> None:
        self._connector = connector
        self._url = url
        self._get_token = get_token
        self._out = out
        self._err = err
        self._heartbeat_seconds = heartbeat_seconds
        self._reply_timeout = reply_timeout
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._connection: WsConnection | None = None

    def open(self) -> None:
        self._connection = self._connector.connect(self._url, self._get_token())

    def run(self, read_line: Callable[[], str]) -> None:
        """Read lines until `exit`, EOF or Ctrl+C; always closes the connection."""
        threading.Thread(target=self._heartbeat, daemon=True).start()
        try:
            while True:
                line = read_line().strip()
                if line == "exit":
                    return
                if line:
                    self._handle(line)
        except (EOFError, KeyboardInterrupt):
            return
        finally:
            self._stop.set()
            self.close()

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None

    def _heartbeat(self) -> None:
        while not self._stop.wait(self._heartbeat_seconds):
            with self._lock:
                if self._connection is None:
                    return
                try:
                    self._connection.send(json.dumps({"action": "ping"}))
                except WsClosedError:
                    continue

    def _handle(self, line: str) -> None:
        try:
            parsed = parse_expression(line)
        except ValueError as error:
            self._err.print(f"error: {error}", markup=False)
            return
        tx_id = ids.generate_tx_id()
        request = json.dumps(
            {
                "action": "calculate",
                "txId": tx_id,
                "a": format(parsed.a, "f"),
                "b": format(parsed.b, "f"),
                "op": parsed.op.value,
            }
        )
        try:
            self._exchange(request, tx_id)
        except WsClosedError:
            self._reconnect_and_retry(request, tx_id)

    def _exchange(self, request: str, tx_id: str) -> None:
        with self._lock:
            if self._connection is None:
                raise WsClosedError
            self._connection.send(request)
        self._await_reply(tx_id)

    def _reconnect_and_retry(self, request: str, tx_id: str) -> None:
        with self._lock:
            try:
                self._connection = self._connector.connect(self._url, self._get_token())
            except CliError as error:
                self._connection = None
                raise CliError(f"could not reconnect: {error}") from None
        self._out.print("reconnected", markup=False)
        try:
            self._exchange(request, tx_id)
        except WsClosedError:
            raise CliError("the server closed the connection again") from None

    def _await_reply(self, tx_id: str) -> None:
        deadline = time.monotonic() + self._reply_timeout
        while (remaining := deadline - time.monotonic()) > 0:
            connection = self._connection
            if connection is None:
                raise WsClosedError
            try:
                raw = connection.recv(remaining)
            except TimeoutError:
                break
            if self._show(raw, tx_id):
                return
        self._err.print(
            f"error: no reply within {self._reply_timeout:g} seconds; "
            "the result may still appear in 'calc history'",
            markup=False,
        )

    def _show(self, raw: str, tx_id: str) -> bool:
        """Print the reply for `tx_id`; return False for messages that must be skipped."""
        try:
            message = json.loads(raw)
            kind = message["type"]
        except (ValueError, KeyError, TypeError):
            self._err.print("error: invalid message from the server", markup=False)
            return True
        if kind == "result":
            item = message.get("calculation")
            if not isinstance(item, dict) or item.get("txId") != tx_id:
                return False
            if not _is_well_formed(item):
                self._err.print("error: invalid response from the service", markup=False)
                return True
            print_calculation(self._out, item)
            return True
        if kind == "error" and message.get("code") == "UNKNOWN_ACTION":
            return False
        code, text = clean_text(message.get("code", "")), clean_text(message.get("message", ""))
        self._err.print(f"error: {code}: {text}", markup=False)
        return True


def _is_well_formed(item: dict[str, Any]) -> bool:
    """True when `item` has what `print_calculation` needs."""
    status = item.get("status")
    if status == "ERROR":
        return isinstance(item.get("errorCode"), str)
    result = item.get("result")
    return (
        isinstance(status, str)
        and isinstance(result, (int, float))
        and not isinstance(result, bool)
    )
