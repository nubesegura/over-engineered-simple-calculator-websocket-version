import json
import logging
import sys
from typing import Any

import pytest
from typer.testing import CliRunner

from calc_cli.common.config import Config, save_config
from calc_cli.common.ws_session import WsClosedError, WsConnectError, WsConnection
from calc_cli.ops_app import OpsDependencies, create_app
from tests.conftest import ID_TOKEN, Env

REALTIME = "abc123.appsync-realtime-api.us-east-2.amazonaws.com"
HTTP = "abc123.appsync-api.us-east-2.amazonaws.com"
OPERATION = {
    "type": "operation",
    "txId": "tx-1",
    "user": "11111111...",
    "a": "10",
    "b": "2",
    "op": "DIVIDE",
    "result": "5",
    "errorCode": None,
    "status": "OK",
    "transport": "websocket",
    "createdAt": "2026-10-15T09:05:07.123Z",
}
FAILED = {
    **OPERATION,
    "txId": "tx-2",
    "b": "0",
    "result": None,
    "errorCode": "DIVIDE_BY_ZERO",
    "status": "ERROR",
    "transport": "graphql",
}
SESSION = {
    "type": "session",
    "event": "connected",
    "user": "22222222...",
    "ts": "2026-10-15T09:06:00Z",
}

Item = str | BaseException


def data(event: object) -> str:
    return json.dumps({"type": "data", "id": "x", "event": json.dumps(event)})


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeEventsConnection:
    """Answers the handshake itself, then plays `script`; silence advances the fake clock."""

    def __init__(
        self,
        clock: FakeClock,
        script: list[Item],
        ack_ms: int = 60_000,
        subscribe_error: str | None = None,
    ) -> None:
        self.clock = clock
        self.script = script
        self.ack_ms = ack_ms
        self.subscribe_error = subscribe_error
        self.sent: list[dict[str, Any]] = []
        self.inbox: list[str] = []
        self.closed = False

    def send(self, text: str) -> None:
        if self.closed:
            raise WsClosedError
        message = json.loads(text)
        self.sent.append(message)
        if message["type"] == "connection_init":
            self.inbox.append(
                json.dumps({"type": "connection_ack", "connectionTimeoutMs": self.ack_ms})
            )
        elif message["type"] == "subscribe":
            self.inbox.append(self._subscribe_reply(message["id"]))

    def _subscribe_reply(self, sub_id: str) -> str:
        if self.subscribe_error:
            error = {"errorType": self.subscribe_error, "message": "denied"}
            return json.dumps({"type": "subscribe_error", "id": sub_id, "errors": [error]})
        return json.dumps({"type": "subscribe_success", "id": sub_id})

    def recv(self, timeout: float) -> str:
        if self.closed:
            raise WsClosedError
        if self.inbox:
            return self.inbox.pop(0)
        if self.script:
            item = self.script.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        self.clock.now += timeout
        raise TimeoutError

    def close(self) -> None:
        self.closed = True


class CrashingConnector:
    """Fails with an unexpected error while the token is a local of the calling frames."""

    def connect(self, url: str, http_domain: str, id_token: str) -> WsConnection:
        raise RuntimeError("unexpected failure")


class FakeEventsConnector:
    def __init__(self) -> None:
        self.queue: list[FakeEventsConnection | Exception] = []
        self.calls: list[tuple[str, str, str]] = []

    def connect(self, url: str, http_domain: str, id_token: str) -> WsConnection:
        self.calls.append((url, http_domain, id_token))
        item = self.queue.pop(0) if self.queue else WsConnectError("down")
        if isinstance(item, Exception):
            raise item
        return item


class Ops:
    def __init__(self, env: Env) -> None:
        self.env = env
        self.clock = FakeClock()
        self.connector = FakeEventsConnector()
        self.runner = CliRunner(env={"COLUMNS": "140"})

    def connection(self, script: list[Item], **kwargs: Any) -> FakeEventsConnection:
        connection = FakeEventsConnection(self.clock, script, **kwargs)
        self.connector.queue.append(connection)
        return connection

    def deps(self) -> OpsDependencies:
        return OpsDependencies(
            home=self.env.home,
            cognito_factory=lambda region: self.env.cognito,
            now=lambda: self.env.clock[0],
            clock=self.clock,
            sleep=self.clock.sleep,
            events_connector=self.connector,
        )

    def invoke(self, *args: str) -> Any:
        return self.runner.invoke(create_app(self.deps()), ["watch", *args])


@pytest.fixture
def ops(env: Env) -> Ops:
    save_config(
        env.home,
        Config(
            "us-east-2",
            "pool-id",
            "client-id",
            "https://example.invalid/graphql",
            None,
            HTTP,
            REALTIME,
        ),
    )
    assert env.invoke("login").exit_code == 0
    return Ops(env)


def test_watch_prints_operations_and_sessions_and_a_summary(ops: Ops) -> None:
    connection = ops.connection([data(OPERATION), data(FAILED), data(SESSION)])
    result = ops.invoke("--max-events", "3")
    assert result.exit_code == 0
    assert result.output.splitlines() == [
        "Watching /ops/*",
        "09:05:07 11111111... websocket 10 / 2 = 5 txId tx-1",
        "09:05:07 11111111... graphql 10 / 0 = DIVIDE_BY_ZERO txId tx-2",
        "09:06:00 22222222... connected",
        "Received 3 events (operation: 2, session: 1, other: 0)",
    ]
    url, host, token = ops.connector.calls[0]
    assert (url, host, token) == (f"wss://{REALTIME}/event/realtime", HTTP, ID_TOKEN)
    subscribe = next(m for m in connection.sent if m["type"] == "subscribe")
    assert subscribe["channel"] == "/ops/*"
    assert subscribe["authorization"] == {"host": HTTP, "Authorization": ID_TOKEN}
    assert connection.sent[-1] == {"type": "unsubscribe", "id": subscribe["id"]}
    assert connection.closed


def test_an_operation_received_twice_is_printed_once(ops: Ops) -> None:
    # /ops/* delivers an error from /ops/operations and from /ops/errors with the same txId.
    ops.connection([data(FAILED), data(FAILED), data(OPERATION)])
    result = ops.invoke("--max-events", "2")
    assert result.output.count("txId tx-2") == 1
    assert "Received 2 events (operation: 2, session: 0, other: 0)" in result.output


def test_event_list_shape_of_the_documentation_is_accepted(ops: Ops) -> None:
    raw = json.dumps({"type": "data", "id": "x", "event": [json.dumps(SESSION)]})
    ops.connection([raw])
    result = ops.invoke("--max-events", "1")
    assert "09:06:00 22222222... connected" in result.output


def test_unauthorized_subscription_exits_with_one(ops: Ops) -> None:
    connection = ops.connection([], subscribe_error="UnauthorizedException")
    result = ops.invoke()
    assert result.exit_code == 1
    assert "error: not authorized to watch operations" in result.output
    assert "Watching" not in result.output
    assert connection.closed


def test_other_subscribe_errors_are_reported_without_the_server_text(ops: Ops) -> None:
    ops.connection([], subscribe_error="SubscriptionProcessingError")
    result = ops.invoke()
    assert result.exit_code == 1
    assert "subscription rejected: SubscriptionProcessingError" in result.output


def test_not_configured(env: Env) -> None:
    result = Ops(env).invoke()
    assert result.exit_code == 1
    assert "not configured" in result.output


def test_configuration_without_events_domains(env: Env) -> None:
    save_config(
        env.home, Config("us-east-2", "pool-id", "client-id", "https://example.invalid/graphql")
    )
    result = Ops(env).invoke()
    assert result.exit_code == 1
    assert "no Events API endpoint" in result.output


def test_not_signed_in(env: Env) -> None:
    save_config(
        env.home,
        Config(
            "us-east-2",
            "pool-id",
            "client-id",
            "https://example.invalid/graphql",
            None,
            HTTP,
            REALTIME,
        ),
    )
    ops = Ops(env)
    result = ops.invoke()
    assert result.exit_code == 1
    assert "not signed in; run 'calc login' first" in result.output
    assert ops.connector.calls == []


def test_invalid_domain_in_the_configuration_is_refused(env: Env) -> None:
    save_config(
        env.home,
        Config(
            "us-east-2",
            "pool-id",
            "client-id",
            "https://example.invalid/graphql",
            None,
            HTTP,
            "evil.example/x?y",
        ),
    )
    assert env.invoke("login").exit_code == 0
    ops = Ops(env)
    result = ops.invoke()
    assert result.exit_code == 1
    assert "domain in the configuration is invalid" in result.output
    assert ops.connector.calls == []


def test_silence_longer_than_the_keep_alive_reconnects(ops: Ops) -> None:
    first = ops.connection([], ack_ms=30_000)
    ops.connection([data(SESSION)])
    result = ops.invoke("--max-events", "1")
    assert result.exit_code == 0
    assert "reconnected" in result.output
    assert first.closed
    assert ops.clock.sleeps == [1.0]
    assert len(ops.connector.calls) == 2


def test_server_close_reconnects_and_resubscribes(ops: Ops) -> None:
    ops.connection([WsClosedError()])
    second = ops.connection([data(SESSION)])
    result = ops.invoke("--max-events", "1")
    assert result.exit_code == 0
    assert result.output.count("reconnected") == 1
    assert any(m["type"] == "subscribe" for m in second.sent)


def test_five_failed_reconnects_exit_with_one(ops: Ops) -> None:
    ops.connection([WsClosedError()])
    result = ops.invoke()
    assert result.exit_code == 1
    assert "could not reconnect after 5 attempts" in result.output
    assert ops.clock.sleeps == [1.0, 2.0, 4.0, 8.0, 16.0]
    assert len(ops.connector.calls) == 6


def test_unauthorized_while_reconnecting_stops_at_once(ops: Ops) -> None:
    ops.connection([WsClosedError()])
    ops.connection([], subscribe_error="UnauthorizedException")
    result = ops.invoke()
    assert result.exit_code == 1
    assert "not authorized to watch operations" in result.output
    assert ops.clock.sleeps == [1.0]


def test_ctrl_c_unsubscribes_closes_and_prints_the_summary(ops: Ops) -> None:
    connection = ops.connection([data(OPERATION), KeyboardInterrupt()])
    result = ops.invoke()
    assert result.exit_code == 0
    assert (
        result.output.splitlines()[-1] == "Received 1 events (operation: 1, session: 0, other: 0)"
    )
    assert connection.sent[-1]["type"] == "unsubscribe"
    assert connection.closed


def test_malformed_and_unknown_events_are_skipped_and_counted(ops: Ops) -> None:
    broken = {k: v for k, v in OPERATION.items() if k != "a"}
    ops.connection(
        [
            "not json",
            data("not an object"),
            json.dumps({"type": "data", "id": "x", "event": "{broken"}),
            data(broken),
            data({"type": "weather"}),
            data(SESSION),
        ]
    )
    result = ops.invoke("--max-events", "5")
    assert result.exit_code == 0
    assert result.output.splitlines()[1:] == [
        "09:06:00 22222222... connected",
        "Received 5 events (operation: 0, session: 1, other: 4)",
    ]


def test_server_text_is_cleaned_of_control_characters(ops: Ops) -> None:
    ops.connection([data({**SESSION, "user": "\x1b[31mevil\x07"})])
    result = ops.invoke("--max-events", "1")
    assert "\x1b" not in result.output
    assert "[31mevil" in result.output


def test_the_token_never_reaches_the_output_or_the_logs(
    ops: Ops, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    ops.connection([data(OPERATION), data(FAILED)])
    result = ops.invoke("--max-events", "2")
    assert ID_TOKEN not in result.output
    assert ID_TOKEN not in caplog.text
    ops.connector.queue.clear()
    failed = ops.invoke()
    assert ID_TOKEN not in failed.output


def test_max_seconds_stops_a_quiet_watch(ops: Ops) -> None:
    ops.connection([])
    result = ops.invoke("--max-seconds", "3")
    assert result.exit_code == 0
    assert result.output.splitlines()[-1].startswith("Received 0 events")


def test_an_unexpected_error_does_not_print_locals_or_the_token(
    ops: Ops, capsys: pytest.CaptureFixture[str]
) -> None:
    deps = ops.deps()
    deps.events_connector = CrashingConnector()
    with pytest.raises(RuntimeError) as crash:
        create_app(deps)(["watch"])
    # Typer prints the traceback of an unexpected error through `sys.excepthook`.
    sys.excepthook(RuntimeError, crash.value, crash.value.__traceback__)
    captured = capsys.readouterr()
    assert "unexpected failure" in captured.out + captured.err
    assert ID_TOKEN[:30] not in captured.out + captured.err


def test_accepting_and_dropping_at_once_exhausts_the_reconnect_attempts(ops: Ops) -> None:
    for _ in range(10):
        ops.connection([WsClosedError()])
    result = ops.invoke()
    assert result.exit_code == 1
    assert "could not reconnect after 5 attempts" in result.output
    assert ops.clock.sleeps == [1.0, 2.0, 4.0, 8.0, 16.0]
    assert len(ops.connector.calls) == 6


def test_a_connection_that_stayed_up_resets_the_reconnect_attempts(ops: Ops) -> None:
    ops.connection([WsClosedError()])
    ops.connection([data(SESSION), WsClosedError()])
    ops.connection([data(SESSION)], ack_ms=60_000)
    result = ops.invoke("--max-events", "2")
    assert result.exit_code == 0
    assert result.output.count("reconnected") == 2


@pytest.mark.parametrize(
    ("ack_ms", "expected_sleeps"),
    [(1, 10.0), (float("nan"), 300.0), (10**12, 600.0)],
)
def test_the_server_keep_alive_is_clamped(ops: Ops, ack_ms: float, expected_sleeps: float) -> None:
    first = ops.connection([], ack_ms=ack_ms)
    ops.connection([data(SESSION)])
    result = ops.invoke("--max-events", "1")
    assert result.exit_code == 0
    assert first.closed
    assert 100.0 + expected_sleeps < ops.clock.now < 100.0 + expected_sleeps + 3
