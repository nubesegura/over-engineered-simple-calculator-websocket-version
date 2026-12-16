"""The real connector against a throwaway loopback server (no external network)."""

import json
import logging
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from websockets.http11 import Request, Response
from websockets.sync.server import Server, ServerConnection, serve
from websockets.typing import Subprotocol

from calc_cli.common.ws_session import (
    WebsocketsConnector,
    WsClosedError,
    WsConnectError,
    WsRejectedError,
)

TOKEN = "header.payload.signature"


def _check_header(connection: ServerConnection, request: Request) -> Response | None:
    if request.headers.get("Authorization") != TOKEN:
        return connection.respond(403, "forbidden\n")
    return None


def _echo(connection: ServerConnection) -> None:
    for message in connection:
        if json.loads(message).get("action") == "bye":
            connection.close(1001)
            return
        connection.send(message)


@pytest.fixture
def server() -> Iterator[Server]:
    with serve(_echo, "127.0.0.1", 0, process_request=_check_header) as running:
        thread = threading.Thread(target=running.serve_forever, daemon=True)
        thread.start()
        yield running
        running.shutdown()
        thread.join(timeout=5)


def url_of(server: Server) -> str:
    host, port = server.socket.getsockname()[:2]
    return f"ws://{host}:{port}"


def test_sends_the_token_in_the_authorization_header(server: Server) -> None:
    connection = WebsocketsConnector(allow_insecure=True).connect(url_of(server), TOKEN)
    connection.send(json.dumps({"action": "ping"}))
    assert json.loads(connection.recv(2)) == {"action": "ping"}
    connection.close()


def test_a_missing_or_wrong_token_is_a_rejection(server: Server) -> None:
    with pytest.raises(WsRejectedError):
        WebsocketsConnector(allow_insecure=True).connect(url_of(server), "wrong")


def test_server_close_surfaces_as_closed(server: Server) -> None:
    connection = WebsocketsConnector(allow_insecure=True).connect(url_of(server), TOKEN)
    connection.send(json.dumps({"action": "bye"}))
    with pytest.raises(WsClosedError):
        connection.recv(2)
    with pytest.raises(WsClosedError):
        connection.send("{}")
    connection.close()


def test_unreachable_endpoint_is_a_connect_error() -> None:
    unused: Any = "ws://127.0.0.1:1"
    with pytest.raises(WsConnectError):
        WebsocketsConnector(allow_insecure=True).connect(unused, TOKEN)


MARKER = "oecalc.v1"


def _offered(request: Request) -> list[str]:
    raw = request.headers.get("Sec-WebSocket-Protocol", "")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _serve(
    seen: list[ServerConnection],
    *,
    subprotocols: list[Subprotocol] | None,
    process_response: Any = None,
) -> Server:
    def handler(connection: ServerConnection) -> None:
        seen.append(connection)
        _echo(connection)

    return serve(
        handler,
        "127.0.0.1",
        0,
        process_request=_check_header,
        process_response=process_response,
        subprotocols=subprotocols,
    )


def _run(running: Server) -> threading.Thread:
    thread = threading.Thread(target=running.serve_forever, daemon=True)
    thread.start()
    return thread


def test_offers_only_the_marker_subprotocol_next_to_the_header() -> None:
    seen: list[ServerConnection] = []
    offered: list[list[str]] = []

    def record(connection: ServerConnection, request: Request, response: Response) -> Response:
        offered.append(_offered(request))
        return response

    with _serve(seen, subprotocols=[Subprotocol(MARKER)], process_response=record) as running:
        thread = _run(running)
        connection = WebsocketsConnector(allow_insecure=True).connect(url_of(running), TOKEN)
        connection.send(json.dumps({"action": "ping"}))
        assert json.loads(connection.recv(2)) == {"action": "ping"}
        connection.close()
        running.shutdown()
        thread.join(timeout=5)

    assert offered == [[MARKER]]
    assert seen[0].subprotocol == MARKER


def test_connects_with_no_subprotocol_when_the_server_selects_none() -> None:
    seen: list[ServerConnection] = []

    with _serve(seen, subprotocols=None) as running:
        thread = _run(running)
        connection = WebsocketsConnector(allow_insecure=True).connect(url_of(running), TOKEN)
        connection.send(json.dumps({"action": "ping"}))
        assert json.loads(connection.recv(2)) == {"action": "ping"}
        connection.close()
        running.shutdown()
        thread.join(timeout=5)

    assert seen[0].subprotocol is None


def test_a_subprotocol_that_was_not_offered_is_a_connect_error() -> None:
    seen: list[ServerConnection] = []

    def answer_with_another(
        connection: ServerConnection, request: Request, response: Response
    ) -> Response:
        response.headers["Sec-WebSocket-Protocol"] = "not-offered"
        return response

    with _serve(seen, subprotocols=None, process_response=answer_with_another) as running:
        thread = _run(running)
        with pytest.raises(WsConnectError):
            WebsocketsConnector(allow_insecure=True).connect(url_of(running), TOKEN)
        running.shutdown()
        thread.join(timeout=5)


def test_the_websockets_logger_is_never_at_debug() -> None:
    assert logging.getLogger("websockets").getEffectiveLevel() >= logging.WARNING


def test_a_canary_token_reaches_no_log_output_with_debug_requested(
    caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> None:
    canary = "canary.token-value.9f3a"
    seen: list[ServerConnection] = []

    def accept_canary(connection: ServerConnection, request: Request) -> Response | None:
        return (
            None
            if request.headers.get("Authorization") == canary
            else connection.respond(403, "forbidden\n")
        )

    caplog.set_level(logging.DEBUG)
    logging.getLogger().setLevel(logging.DEBUG)
    with serve(
        lambda connection: seen.append(connection),
        "127.0.0.1",
        0,
        process_request=accept_canary,
        subprotocols=[Subprotocol(MARKER)],
    ) as running:
        thread = _run(running)
        WebsocketsConnector(allow_insecure=True).connect(url_of(running), canary).close()
        with pytest.raises(WsRejectedError):
            WebsocketsConnector(allow_insecure=True).connect(url_of(running), canary + "x")
        running.shutdown()
        thread.join(timeout=5)

    captured = capfd.readouterr()
    for output in (caplog.text, captured.out, captured.err):
        assert canary not in output
