import json
import time
from typing import Any

import pytest

from calc_cli.common.config import CliError, config_from_stack, load_config
from calc_cli.common.ws_session import WebsocketsConnector, WsConnectError, WsRejectedError
from tests.conftest import ID_TOKEN, Env, FakeCloudFormation

WS_URL = "wss://example.invalid/prod"
UNKNOWN_ACTION = json.dumps({"type": "error", "code": "UNKNOWN_ACTION", "message": "x"})


def result_message(request: dict[str, Any], **overrides: Any) -> str:
    calculation = {
        "txId": request["txId"],
        "a": float(request["a"]),
        "b": float(request["b"]),
        "op": request["op"],
        "result": 5.0,
        "status": "OK",
        "errorCode": None,
        "source": "ws",
        "createdAt": "2026-10-14T10:00:00Z",
    }
    calculation.update(overrides)
    return json.dumps({"type": "result", "calculation": calculation})


def start(env: Env, *lines: str) -> Any:
    env.configure_and_login(WS_URL)
    env.lines = list(lines)
    env.ws.replies = lambda request: [result_message(request)]
    return env.invoke("session")


def flat(result: Any) -> str:
    return str(result.output).replace("\n", " ")


def test_connects_with_id_token_and_prints_start_time(env: Env) -> None:
    result = start(env)
    assert result.exit_code == 0
    assert "Connected (session started 1970-01-12T13:46:40+00:00)" in result.output
    assert env.ws.calls == [(WS_URL, ID_TOKEN)]
    assert env.ws.connections[0].closed
    assert ID_TOKEN not in result.output


def test_rejected_handshake_exits_1(env: Env) -> None:
    env.ws.error = WsRejectedError("session rejected")
    result = start(env)
    assert result.exit_code == 1
    assert "session rejected" in result.output


def test_unreachable_endpoint_exits_1(env: Env) -> None:
    env.ws.error = WsConnectError("could not connect to the WebSocket endpoint")
    result = start(env)
    assert result.exit_code == 1
    assert "could not connect" in result.output


def test_not_signed_in_exits_1(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.invoke("logout")
    result = env.invoke("session")
    assert result.exit_code == 1
    assert "not signed in; run 'calc login' first" in flat(result)
    assert env.ws.calls == []


def test_missing_websocket_url_explains_the_fix(env: Env) -> None:
    env.configure_and_login()
    result = env.invoke("session")
    assert result.exit_code == 1
    assert (
        "this stack has no WebSocket endpoint; run 'calc configure --stack <stack>' again"
        in flat(result)
    )
    assert env.ws.calls == []


def test_ok_result_is_printed_like_compute(env: Env) -> None:
    result = start(env, "10 / 2", "exit")
    sent = env.ws.connections[0].sent
    assert result.exit_code == 0
    assert sent[0]["action"] == "calculate"
    assert (sent[0]["a"], sent[0]["b"], sent[0]["op"]) == ("10", "2", "DIVIDE")
    assert "5\ntxId: " + sent[0]["txId"] in result.output


def test_each_line_gets_a_new_tx_id(env: Env) -> None:
    start(env, "1 + 1", "1 + 1")
    sent = env.ws.connections[0].sent
    assert sent[0]["txId"] != sent[1]["txId"]


def test_divide_by_zero_is_printed_and_session_stays_open(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["1 / 0", "2 + 2"]
    env.ws.replies = lambda request: [
        result_message(request, status="ERROR", errorCode="DIVIDE_BY_ZERO", result=None)
        if request["op"] == "DIVIDE"
        else result_message(request, result=4.0)
    ]
    result = env.invoke("session")
    assert result.exit_code == 0
    assert "DIVIDE_BY_ZERO" in result.output
    assert "4\ntxId: " in result.output
    assert len(env.ws.connections[0].sent) == 2


def test_server_error_message_is_printed_without_control_characters(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["1 + 1"]
    env.ws.replies = lambda request: [
        json.dumps(
            {"type": "error", "code": "IDEMPOTENCY_CONFLICT", "message": "txId\x1b[31m reused"}
        )
    ]
    result = env.invoke("session")
    assert result.exit_code == 0
    assert "error: IDEMPOTENCY_CONFLICT: txId[31m reused" in flat(result)
    assert "\x1b" not in result.output


def test_invalid_server_message_is_reported_not_raised(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["1 + 1"]
    env.ws.replies = lambda request: ["not json"]
    result = env.invoke("session")
    assert result.exit_code == 0
    assert "invalid message from the server" in flat(result)


def test_local_parse_error_sends_nothing(env: Env) -> None:
    result = start(env, "hello", "1 +", "")
    assert result.exit_code == 0
    assert "error: expected '<a> <op> <b>'" in flat(result)
    assert env.ws.connections[0].sent == []


def test_exit_closes_and_stops_reading(env: Env) -> None:
    result = start(env, "exit", "1 + 1")
    assert result.exit_code == 0
    assert env.ws.connections[0].sent == []
    assert env.ws.connections[0].closed


def test_ctrl_c_closes_cleanly(env: Env) -> None:
    env.configure_and_login(WS_URL)

    def interrupt() -> str:
        raise KeyboardInterrupt

    env.read_line = interrupt  # type: ignore[method-assign]
    result = env.invoke("session")
    assert result.exit_code == 0
    assert env.ws.connections[0].closed


def test_heartbeat_ping_is_sent_and_its_reply_ignored(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.heartbeat_seconds = 0.01
    env.ws.replies = lambda request: (
        [UNKNOWN_ACTION, result_message(request)]
        if request["action"] == "calculate"
        else [UNKNOWN_ACTION]
    )
    env.lines = ["1 + 1"]

    def line_then_wait_for_ping() -> str:
        if env.lines:
            return env.lines.pop(0)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if any(m["action"] == "ping" for m in env.ws.connections[0].sent):
                break
            time.sleep(0.01)
        raise EOFError

    env.read_line = line_then_wait_for_ping  # type: ignore[method-assign]
    result = env.invoke("session")
    assert result.exit_code == 0
    assert {m["action"] for m in env.ws.connections[0].sent} == {"calculate", "ping"}
    assert "UNKNOWN_ACTION" not in result.output
    assert "5\ntxId: " in result.output


def test_reconnects_once_when_the_server_closes(env: Env) -> None:
    env.ws.close_first_on_send = True
    result = start(env, "1 + 1")
    assert result.exit_code == 0
    assert "reconnected" in result.output
    assert len(env.ws.calls) == 2
    assert env.ws.connections[1].sent[0]["action"] == "calculate"
    assert "5\ntxId: " in result.output


def test_second_close_after_reconnect_fails_the_session(env: Env) -> None:
    env.ws.close_all_on_send = True
    result = start(env, "1 + 1")
    assert result.exit_code == 1
    assert "closed the connection again" in flat(result)


def test_failed_reconnect_fails_the_session(env: Env) -> None:
    env.ws.close_first_on_send = True
    env.ws.fail_after_first = True
    result = start(env, "1 + 1")
    assert result.exit_code == 1
    assert "could not reconnect: session rejected" in flat(result)


def test_timeout_reports_and_session_continues(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["1 + 1", "2 + 2"]
    env.ws.replies = lambda request: []
    result = env.invoke("session")
    assert result.exit_code == 0
    assert "no reply within 15 seconds" in flat(result)
    assert len(env.ws.connections[0].sent) == 2


def test_late_result_of_another_transaction_is_skipped(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["1 + 1"]
    stale = result_message({"txId": "old", "a": "1", "b": "1", "op": "ADD"}, result=99.0)
    env.ws.replies = lambda request: [stale, result_message(request)]
    result = env.invoke("session")
    assert "99\ntxId" not in result.output
    assert "5\ntxId: " in result.output


def test_config_from_stack_stores_the_optional_websocket_url() -> None:
    outputs = {
        "Region": "us-east-2",
        "UserPoolId": "p",
        "UserPoolClientId": "c",
        "GraphQlUrl": "https://example.invalid/graphql",
    }
    assert config_from_stack(FakeCloudFormation(outputs), "s").websocket_url is None
    outputs["WebSocketUrl"] = WS_URL
    assert config_from_stack(FakeCloudFormation(outputs), "s").websocket_url == WS_URL


def test_old_config_file_without_the_field_still_loads(env: Env) -> None:
    env.home.directory.mkdir(parents=True)
    old = {"region": "r", "user_pool_id": "p", "client_id": "c", "graphql_url": "https://x.invalid"}
    env.home.config_path.write_text(json.dumps(old), encoding="utf-8")
    assert load_config(env.home).websocket_url is None


def test_plain_ws_url_is_refused_before_connecting(env: Env) -> None:
    env.configure_and_login("ws://example.invalid/prod")
    result = env.invoke("session")
    assert result.exit_code == 1
    assert "error: the WebSocket URL must use wss://" in flat(result)
    assert env.ws.calls == []


def test_real_connector_refuses_plain_ws_by_default() -> None:
    with pytest.raises(CliError, match="wss://"):
        WebsocketsConnector().connect("ws://127.0.0.1:1", ID_TOKEN)


def test_result_with_missing_fields_is_an_invalid_response(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["10 / 2", "exit"]
    env.ws.replies = lambda request: [
        json.dumps({"type": "result", "calculation": {"txId": request["txId"]}})
    ]
    result = env.invoke("session")
    assert result.exit_code == 0
    assert "error: invalid response from the service" in flat(result)
    assert "Traceback" not in result.output


def test_server_error_code_is_cleaned_of_control_characters(env: Env) -> None:
    env.configure_and_login(WS_URL)
    env.lines = ["10 / 2", "exit"]
    env.ws.replies = lambda request: [
        result_message(request, status="ERROR", result=None, errorCode="BAD\x1b[31mCODE")
    ]
    result = env.invoke("session")
    assert "BAD[31mCODE" in result.output
    assert "\x1b" not in result.output
