"""The real connector against a throwaway loopback server (no external network)."""

import json
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from websockets.http11 import Request, Response
from websockets.sync.server import Server, ServerConnection, serve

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
