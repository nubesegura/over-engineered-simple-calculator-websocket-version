"""The real events connector against a throwaway loopback server (no external network)."""

import base64
import json
import threading
from collections.abc import Iterator

import pytest
from websockets.http11 import Request, Response
from websockets.sync.server import Server, ServerConnection, serve

from calc_cli.common.config import CliError
from calc_cli.common.events_client import (
    WebsocketsEventsConnector,
    auth_subprotocol,
    realtime_url,
)
from calc_cli.common.ws_session import WsRejectedError

TOKEN = "header.payload.signature"
HOST = "abc123.appsync-api.us-east-2.amazonaws.com"
OFFERED: list[str] = []
REFUSE: list[bool] = []


def _check(connection: ServerConnection, request: Request) -> Response | None:
    OFFERED[:] = [p.strip() for p in request.headers.get("Sec-WebSocket-Protocol", "").split(",")]
    if REFUSE or not any(p.startswith("header-") for p in OFFERED):
        return connection.respond(403, "forbidden\n")
    return None


def _answer(connection: ServerConnection) -> None:
    connection.send(json.dumps({"type": "protocol", "value": connection.subprotocol}))


@pytest.fixture
def server() -> Iterator[Server]:
    with serve(
        _answer,
        "127.0.0.1",
        0,
        process_request=_check,
        subprotocols=["aws-appsync-event-ws"],  # type: ignore[list-item]
    ) as running:
        thread = threading.Thread(target=running.serve_forever, daemon=True)
        thread.start()
        yield running
        running.shutdown()
        thread.join(timeout=5)


def test_handshake_offers_both_subprotocols_with_the_authorization_header(server: Server) -> None:
    host, port = server.socket.getsockname()[:2]
    connection = WebsocketsEventsConnector(allow_insecure=True).connect(
        f"ws://{host}:{port}/event/realtime", HOST, TOKEN
    )
    assert json.loads(connection.recv(2)) == {"type": "protocol", "value": "aws-appsync-event-ws"}
    connection.close()
    assert "aws-appsync-event-ws" in OFFERED
    encoded = next(p for p in OFFERED if p.startswith("header-"))[len("header-") :]
    assert "=" not in encoded
    decoded = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    assert decoded == {"host": HOST, "Authorization": TOKEN}


def test_a_refused_handshake_is_a_rejection(server: Server) -> None:
    host, port = server.socket.getsockname()[:2]
    REFUSE.append(True)
    try:
        with pytest.raises(WsRejectedError):
            WebsocketsEventsConnector(allow_insecure=True).connect(
                f"ws://{host}:{port}", HOST, TOKEN
            )
    finally:
        REFUSE.clear()


def test_plain_ws_is_refused_before_connecting() -> None:
    with pytest.raises(CliError, match="wss://"):
        WebsocketsEventsConnector().connect("ws://127.0.0.1:1/event/realtime", HOST, TOKEN)


def test_hostile_domains_are_refused() -> None:
    with pytest.raises(CliError):
        realtime_url("host/evil?x")
    with pytest.raises(CliError):
        auth_subprotocol("bad host", TOKEN)


@pytest.mark.parametrize(
    "domain",
    [f"{HOST}\n", "evil.example.com", "x.amazonaws.com.evil.io"],
)
def test_a_trailing_newline_or_a_foreign_host_is_refused(domain: str) -> None:
    with pytest.raises(CliError):
        auth_subprotocol(domain, TOKEN)
