import base64
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from calc_cli.calc_app import Dependencies, create_app
from calc_cli.common.config import CalcHome, Config, save_config
from calc_cli.common.ws_session import WsClosedError, WsConnection, WsRejectedError

NOW = 1_000_000.0
EMAIL = "test-user-1@example.com"
SUB = "11111111-2222-4333-8444-555555555555"


def make_jwt(claims: dict[str, str]) -> str:
    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'RS256'})}.{part(claims)}.c2lnbmF0dXJl"


ID_TOKEN = make_jwt({"email": EMAIL, "sub": SUB})


class FakeCognito:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[dict[str, Any]] = []

    def initiate_auth(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("NotAuthorizedException: Incorrect username or password")
        result: dict[str, Any] = {
            "IdToken": ID_TOKEN,
            "AccessToken": "access-token-value",
            "ExpiresIn": 3600,
        }
        if kwargs["AuthFlow"] == "USER_PASSWORD_AUTH":
            result["RefreshToken"] = "refresh-token-value"
        return {"AuthenticationResult": result}


class FakeCloudFormation:
    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs

    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
        listed = [{"OutputKey": k, "OutputValue": v} for k, v in self.outputs.items()]
        return {"Stacks": [{"Outputs": listed}]}


class FakeTransport:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.responder: Callable[[dict[str, Any]], dict[str, Any]] = lambda payload: {"data": {}}

    def post(self, url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        self.requests.append({"url": url, "headers": headers, "payload": payload})
        return self.responder(payload)


class FakeWsConnection:
    """Scripted connection: `replies` maps each sent message to the messages the server returns."""

    def __init__(self, replies: Callable[[dict[str, Any]], list[str]]) -> None:
        self.replies = replies
        self.sent: list[dict[str, Any]] = []
        self.inbox: list[str] = []
        self.closed = False
        self.close_on_send = False

    def send(self, text: str) -> None:
        if self.closed or self.close_on_send:
            raise WsClosedError
        message = json.loads(text)
        self.sent.append(message)
        self.inbox.extend(self.replies(message))

    def recv(self, timeout: float) -> str:
        if self.closed:
            raise WsClosedError
        if not self.inbox:
            raise TimeoutError
        return self.inbox.pop(0)

    def close(self) -> None:
        self.closed = True


class FakeWsConnector:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.connections: list[FakeWsConnection] = []
        self.error: Exception | None = None
        self.replies: Callable[[dict[str, Any]], list[str]] = lambda message: []
        self.close_first_on_send = False
        self.close_all_on_send = False
        self.fail_after_first = False

    def connect(self, url: str, id_token: str) -> WsConnection:
        if self.error is not None or (self.fail_after_first and self.calls):
            self.calls.append((url, id_token))
            raise self.error or WsRejectedError("session rejected")
        self.calls.append((url, id_token))
        connection = FakeWsConnection(self.replies)
        connection.close_on_send = self.close_all_on_send or (
            self.close_first_on_send and not self.connections
        )
        self.connections.append(connection)
        return connection


class Env:
    def __init__(self, tmp_path: Path) -> None:
        self.home = CalcHome(tmp_path)
        self.cognito = FakeCognito()
        self.transport = FakeTransport()
        self.clock = [NOW]
        self.stack_outputs = {
            "Region": "us-east-2",
            "UserPoolId": "pool-id",
            "UserPoolClientId": "client-id",
            "GraphQlUrl": "https://example.invalid/graphql",
        }
        self.ws = FakeWsConnector()
        self.lines: list[str] = []
        self.heartbeat_seconds = 3600.0
        self.runner = CliRunner(env={"COLUMNS": "140"})

    def invoke(self, *args: str) -> Any:
        deps = Dependencies(
            home=self.home,
            transport=self.transport,
            cloudformation_factory=lambda profile, region: FakeCloudFormation(self.stack_outputs),
            cognito_factory=lambda region: self.cognito,
            prompt_email=lambda: EMAIL,
            prompt_password=lambda: "Sup3r-Secret-Pass!",
            now=lambda: self.clock[0],
            ws_connector=self.ws,
            read_line=self.read_line,
            heartbeat_seconds=self.heartbeat_seconds,
        )
        return self.runner.invoke(create_app(deps), list(args))

    def read_line(self) -> str:
        if not self.lines:
            raise EOFError
        return self.lines.pop(0)

    def configure_and_login(self, websocket_url: str | None = None) -> None:
        save_config(
            self.home,
            Config(
                "us-east-2",
                "pool-id",
                "client-id",
                "https://example.invalid/graphql",
                websocket_url,
            ),
        )
        assert self.invoke("login").exit_code == 0


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)
