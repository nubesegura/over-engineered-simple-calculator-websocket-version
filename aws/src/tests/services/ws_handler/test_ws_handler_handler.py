import importlib.util
import io
import json
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import boto3
import pytest
from aws_lambda_powertools.utilities.idempotency.exceptions import (
    IdempotencyAlreadyInProgressError,
)
from moto import mock_aws
from n12_rows import ROWS, Row

from calc_core.application.ports.event_publisher import PublishResult

TX_ID = "3f2b8c1e-5d4a-4b7e-9c10-0a1b2c3d4e5f"
SUB = "c1d2e3f4-aaaa-4bbb-8ccc-123456789abc"
OTHER_SUB = "d9e8f7a6-bbbb-4ccc-8ddd-abcdefabcdef"
CONNECTION_ID = "L0SM9cOFvHcCIhw="
HANDLER_PATH = Path(__file__).parents[3] / "services" / "ws_handler" / "handler.py"


@dataclass
class FakeContext:
    function_name: str = "ws-handler"
    memory_limit_in_mb: int = 256
    invoked_function_arn: str = "arn:aws:lambda:us-east-2:000000000000:function:ws-handler"
    aws_request_id: str = "req-1"

    def get_remaining_time_in_millis(self) -> int:
        return 10000


@dataclass
class FakePublisher:
    fail: bool = False
    calls: list[tuple[str, list[dict[str, Any]]]] = field(default_factory=list)

    def publish(self, channel: str, events: list[dict[str, Any]], deadline: float | None = None) -> PublishResult:
        self.calls.append((channel, events))
        if self.fail:
            raise RuntimeError("events API down")
        return PublishResult(published=len(events))


@pytest.fixture
def log_stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def publisher() -> FakePublisher:
    return FakePublisher()


@pytest.fixture
def handler(monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO, publisher: FakePublisher) -> Iterator[ModuleType]:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-2",
        "TABLE_CALCULATIONS": "calculations-test",
        "TABLE_IDEMPOTENCY": "idempotency-test",
        "POWERTOOLS_SERVICE_NAME": "ws-handler",
        "POWERTOOLS_TRACE_DISABLED": "true",
        "LOG_LEVEL": "INFO",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("EVENTS_HTTP_DOMAIN", raising=False)
    with mock_aws():
        dynamodb = boto3.client("dynamodb")
        create_table(dynamodb, "calculations-test", "userId", "sk")
        create_table(dynamodb, "idempotency-test", "id", None)
        # Several services expose a module called `handler`: load this one by path, own name.
        spec = importlib.util.spec_from_file_location("ws_handler_handler", HANDLER_PATH)
        assert spec is not None
        assert spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        module.logger.registered_handler.setStream(log_stream)
        monkeypatch.setattr(module, "_publisher", publisher)
        yield module
        sys.modules.pop(spec.name, None)


def create_table(client: Any, name: str, hash_key: str, range_key: str | None) -> None:
    keys = [{"AttributeName": hash_key, "KeyType": "HASH"}]
    attributes = [{"AttributeName": hash_key, "AttributeType": "S"}]
    if range_key:
        keys.append({"AttributeName": range_key, "KeyType": "RANGE"})
        attributes.append({"AttributeName": range_key, "AttributeType": "S"})
    client.create_table(
        TableName=name,
        KeySchema=keys,
        AttributeDefinitions=attributes,
        BillingMode="PAY_PER_REQUEST",
    )


def make_event(
    route: str,
    body: str | None = None,
    sub: str | None = SUB,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    authorizer: dict[str, Any] = {"principalId": sub, "integrationLatency": 12}
    if sub is not None:
        authorizer.update({"sub": sub, "subPrefix": sub[:8]})
    event: dict[str, Any] = {
        "headers": headers or {},
        "requestContext": {
            "routeKey": route,
            "eventType": {"$connect": "CONNECT", "$disconnect": "DISCONNECT"}.get(route, "MESSAGE"),
            "connectionId": CONNECTION_ID,
            "requestId": "Ffd7lHbPoAMF2Pw=",
            "stage": "prod",
            "authorizer": authorizer if sub is not None else {},
        },
        "isBase64Encoded": False,
    }
    if body is not None:
        event["body"] = body
    return event


def message(**overrides: Any) -> str:
    payload: dict[str, Any] = {
        "action": "calculate",
        "txId": TX_ID,
        "a": "10",
        "b": 2,
        "op": "DIVIDE",
    }
    payload.update(overrides)
    return json.dumps({k: v for k, v in payload.items() if v is not None})


def invoke(handler: ModuleType, event: dict[str, Any]) -> dict[str, Any]:
    response: dict[str, Any] = handler.lambda_handler(event, FakeContext())
    return response


def reply(response: dict[str, Any]) -> dict[str, Any]:
    assert response["statusCode"] == 200
    body: dict[str, Any] = json.loads(response["body"])
    return body


def count_items(table: str) -> int:
    return int(boto3.client("dynamodb").scan(TableName=table, Select="COUNT")["Count"])


@pytest.mark.parametrize(("route", "state"), [("$connect", "connected"), ("$disconnect", "disconnected")])
def test_session_routes_publish_one_event(
    handler: ModuleType, publisher: FakePublisher, route: str, state: str
) -> None:
    response = invoke(handler, make_event(route))

    assert response == {"statusCode": 200}
    assert len(publisher.calls) == 1
    channel, events = publisher.calls[0]
    assert channel == "/ops/sessions"
    assert len(events) == 1
    event = events[0]
    assert event["type"] == "session"
    assert event["event"] == state
    assert event["user"] == f"{SUB[:8]}..."
    assert event["connectionId"] == CONNECTION_ID
    assert event["ts"].endswith("Z")
    assert SUB not in json.dumps(event)


def test_connect_succeeds_when_publishing_fails(handler: ModuleType, publisher: FakePublisher) -> None:
    publisher.fail = True

    assert invoke(handler, make_event("$connect")) == {"statusCode": 200}
    assert len(publisher.calls) == 1


def test_connect_without_authorizer_identity_is_forbidden(handler: ModuleType, publisher: FakePublisher) -> None:
    assert invoke(handler, make_event("$connect", sub=None)) == {"statusCode": 403}
    assert publisher.calls == []


def test_disconnect_without_authorizer_identity_is_ok_and_publishes_nothing(
    handler: ModuleType, publisher: FakePublisher, log_stream: io.StringIO
) -> None:
    assert invoke(handler, make_event("$disconnect", sub=None)) == {"statusCode": 200}
    assert publisher.calls == []
    assert "WARNING" in log_stream.getvalue()


def test_session_publisher_uses_a_short_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-2",
        "TABLE_CALCULATIONS": "calculations-test",
        "TABLE_IDEMPOTENCY": "idempotency-test",
    }.items():
        monkeypatch.setenv(name, value)
    captured: dict[str, Any] = {}

    def fake_builder(settings: object, **kwargs: Any) -> FakePublisher:
        captured.update(kwargs)
        return FakePublisher()

    monkeypatch.setattr("calc_core.config.container.build_event_publisher", fake_builder)
    spec = importlib.util.spec_from_file_location("ws_handler_budget", HANDLER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        with mock_aws():
            spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)

    assert captured == {"max_attempts": 1, "timeout_seconds": 1.0}


def test_calculate_returns_the_result_and_stores_one_row(handler: ModuleType) -> None:
    body = reply(invoke(handler, make_event("calculate", message(op="ADD"))))

    assert body["type"] == "result"
    calculation = body["calculation"]
    assert set(calculation) == {
        "txId",
        "a",
        "b",
        "op",
        "result",
        "status",
        "errorCode",
        "source",
        "createdAt",
    }
    assert (calculation["a"], calculation["b"], calculation["result"]) == (10.0, 2.0, 12.0)
    assert calculation["status"] == "OK"
    assert calculation["errorCode"] is None
    assert calculation["source"] == "ws"
    assert calculation["createdAt"].endswith("Z")
    assert count_items("calculations-test") == 1


def test_largest_storable_quotient_is_a_result(handler: ModuleType) -> None:
    body = reply(invoke(handler, make_event("calculate", message(a="1", b="1e-37"))))

    assert body["type"] == "result"
    assert body["calculation"]["status"] == "OK"


@pytest.mark.parametrize(("a", "b"), [("1", "1e-38"), ("1e15", "1e-130")])
def test_unstorable_quotient_is_an_invalid_operand_result(handler: ModuleType, a: str, b: str) -> None:
    body = reply(invoke(handler, make_event("calculate", message(a=a, b=b))))

    calculation = body["calculation"]
    assert body["type"] == "result"
    assert calculation["status"] == "ERROR"
    assert calculation["errorCode"] == "INVALID_OPERAND"
    assert calculation["result"] is None
    assert boto3.client("dynamodb").scan(TableName="calculations-test")["Count"] == 1


def test_divide_by_zero_is_a_normal_result_stored_as_error(handler: ModuleType) -> None:
    body = reply(invoke(handler, make_event("calculate", message(b="0"))))

    calculation = body["calculation"]
    assert body["type"] == "result"
    assert calculation["status"] == "ERROR"
    assert calculation["errorCode"] == "DIVIDE_BY_ZERO"
    assert calculation["result"] is None
    assert calculation["source"] == "ws"
    item = boto3.client("dynamodb").scan(TableName="calculations-test")["Items"][0]
    assert item["source"]["S"] == "ws"
    assert item["status"]["S"] == "ERROR"


def test_retry_returns_the_same_calculation_and_one_row(handler: ModuleType) -> None:
    first = reply(invoke(handler, make_event("calculate", message())))
    second = reply(invoke(handler, make_event("calculate", message())))

    assert second == first
    assert count_items("calculations-test") == 1


def test_same_tx_id_with_another_payload_is_a_conflict(handler: ModuleType) -> None:
    invoke(handler, make_event("calculate", message()))

    body = reply(invoke(handler, make_event("calculate", message(a="11"))))

    assert body["type"] == "error"
    assert body["code"] == "IDEMPOTENCY_CONFLICT"
    assert count_items("calculations-test") == 1


def test_same_tx_id_for_another_user_is_a_separate_calculation(handler: ModuleType) -> None:
    invoke(handler, make_event("calculate", message()))

    body = reply(invoke(handler, make_event("calculate", message(), sub=OTHER_SUB)))

    assert body["type"] == "result"
    assert count_items("calculations-test") == 2


@pytest.mark.parametrize(
    "body",
    [
        message(padding="x" * 1100),
        "not json",
        "[1, 2]",
        '{"txId": "' + TX_ID + '", "a": NaN, "b": 1, "op": "ADD"}',
        message(txId="not-a-uuid"),
        message(txId="3F2B8C1E-5D4A-4B7E-9C10-0A1B2C3D4E5F"),
        message(txId=None),
        message(a="Infinity"),
        message(a="NaN"),
        message(a="abc"),
        message(b=1e400),
        message(a="1e200"),
        message(a="1e999999999"),
        message(a="-1e-999999999"),
        message(a="9" * 900),
        message(b=10**200),
        message(a=True),
        message(a=[1]),
        message(a=None),
        message(op="POWER"),
        message(op=None),
        "[" * 1000,
    ],
    ids=[
        "oversize",
        "bad-json",
        "not-object",
        "nan-constant",
        "bad-tx-id",
        "uppercase-tx-id",
        "missing-tx-id",
        "infinity-string",
        "nan-string",
        "text-number",
        "float-overflow",
        "huge-exponent-200",
        "huge-exponent-999999999",
        "tiny-exponent",
        "900-digit-integer",
        "json-huge-integer",
        "boolean-number",
        "list-number",
        "missing-number",
        "unknown-op",
        "missing-op",
        "deeply-nested",
    ],
)
def test_invalid_input_is_a_client_error_and_writes_nothing(handler: ModuleType, body: str) -> None:
    result = reply(invoke(handler, make_event("calculate", body)))

    assert result == {"type": "error", "code": "INVALID_REQUEST", "message": "Invalid request"}
    assert count_items("calculations-test") == 0
    assert count_items("idempotency-test") == 0


def test_out_of_range_operand_is_a_warning_not_an_error(handler: ModuleType, log_stream: io.StringIO) -> None:
    invoke(handler, make_event("calculate", message(a="1e200")))

    levels = {json.loads(line)["level"] for line in log_stream.getvalue().splitlines() if line}
    assert "WARNING" in levels
    assert "ERROR" not in levels


def test_missing_body_is_invalid(handler: ModuleType) -> None:
    result = reply(invoke(handler, make_event("calculate")))

    assert result["code"] == "INVALID_REQUEST"


def test_identity_is_never_read_from_the_message(handler: ModuleType) -> None:
    invoke(handler, make_event("calculate", message(sub=OTHER_SUB, user=OTHER_SUB)))

    item = boto3.client("dynamodb").scan(TableName="calculations-test")["Items"][0]
    assert item["userId"]["S"] == SUB


def test_missing_authorizer_context_fails_closed(handler: ModuleType) -> None:
    result = reply(invoke(handler, make_event("calculate", message(), sub=None)))

    assert result["type"] == "error"
    assert result["code"] == "UNAUTHORIZED"
    assert count_items("calculations-test") == 0


@pytest.mark.parametrize("body", ['{"action": "ping"}', '{"action": "nope"}', None])
def test_default_route_is_unknown_action(handler: ModuleType, body: str | None) -> None:
    result = reply(invoke(handler, make_event("$default", body)))

    assert result == {"type": "error", "code": "UNKNOWN_ACTION"}


def test_unexpected_failure_is_internal_error_with_status_200(
    handler: ModuleType, monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO
) -> None:
    def explode(command: object) -> None:
        raise RuntimeError("table unavailable")

    monkeypatch.setattr(handler._use_case, "execute", explode)

    result = reply(invoke(handler, make_event("calculate", message())))

    assert result == {"type": "error", "code": "INTERNAL_ERROR", "message": "Internal error"}
    assert "table unavailable" in log_stream.getvalue()


def test_request_in_progress_is_a_retryable_warning(
    handler: ModuleType, monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO
) -> None:
    def busy(command: object) -> None:
        raise IdempotencyAlreadyInProgressError("in progress")

    monkeypatch.setattr(handler._use_case, "execute", busy)

    result = reply(invoke(handler, make_event("calculate", message())))

    assert result == {
        "type": "error",
        "code": "IN_PROGRESS",
        "message": "Request in progress, retry",
    }
    levels = {json.loads(line)["level"] for line in log_stream.getvalue().splitlines() if line}
    assert "ERROR" not in levels


def test_logs_have_correlation_id_and_prefix_but_no_full_sub_or_body(
    handler: ModuleType, log_stream: io.StringIO
) -> None:
    invoke(handler, make_event("calculate", message(secretNote="do-not-log-me")))

    lines = [json.loads(line) for line in log_stream.getvalue().splitlines() if line]
    assert lines
    assert all(line["correlationId"] == "Ffd7lHbPoAMF2Pw=" for line in lines)
    assert all(line["userId"] == SUB[:8] for line in lines)
    assert SUB not in log_stream.getvalue()
    assert "do-not-log-me" not in log_stream.getvalue()


def test_missing_table_environment_fails_at_cold_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TABLE_CALCULATIONS", raising=False)
    spec = importlib.util.spec_from_file_location("ws_handler_cold_start", HANDLER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)

    with pytest.raises(Exception, match="TABLE_CALCULATIONS"):
        spec.loader.exec_module(module)


LEAKY_VALUE = "eyJhbGciOiJSUzI1NiJ9.query-token-must-not-leak.signature"


def connect_event_with_query_token() -> dict[str, Any]:
    event = make_event("$connect")
    event["queryStringParameters"] = {"token": LEAKY_VALUE}
    event["multiValueQueryStringParameters"] = {"token": [LEAKY_VALUE]}
    return event


@pytest.mark.parametrize("publisher_fails", [False, True])
def test_connect_never_logs_the_event_or_the_query_token(
    handler: ModuleType,
    publisher: FakePublisher,
    log_stream: io.StringIO,
    publisher_fails: bool,
) -> None:
    publisher.fail = publisher_fails

    assert invoke(handler, connect_event_with_query_token()) == {"statusCode": 200}

    output = log_stream.getvalue()
    assert output
    assert LEAKY_VALUE not in output
    assert "queryStringParameters" not in output
    assert LEAKY_VALUE not in json.dumps(publisher.calls)


def test_connect_without_identity_never_logs_the_query_token(handler: ModuleType, log_stream: io.StringIO) -> None:
    event = connect_event_with_query_token()
    event["requestContext"]["authorizer"] = {}

    assert invoke(handler, event) == {"statusCode": 403}
    assert LEAKY_VALUE not in log_stream.getvalue()


def test_connect_does_not_annotate_the_trace_with_the_query_token(
    handler: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: list[object] = []
    for method in ("put_annotation", "put_metadata"):
        monkeypatch.setattr(handler.tracer, method, lambda *a, **k: recorded.append((a, k)))

    invoke(handler, connect_event_with_query_token())

    assert LEAKY_VALUE not in repr(recorded)


def test_handler_source_never_reads_the_query_string() -> None:
    source = HANDLER_PATH.read_text(encoding="utf-8")

    assert "queryStringParameters" not in source
    assert "multiValueQueryStringParameters" not in source
    assert "log_event=True" not in source


ECHO = {"Sec-WebSocket-Protocol": "oecalc.v1"}
CANARY = "canary.token-value.9f3a"


@pytest.mark.parametrize("row", ROWS, ids=[row.case for row in ROWS])
def test_n14_echo_follows_the_shared_parser_on_every_n12_row(handler: ModuleType, row: Row) -> None:
    response = invoke(handler, make_event("$connect", headers={"Sec-WebSocket-Protocol": row.value}))

    assert response == ({"statusCode": 200, "headers": ECHO} if row.marker_offered else {"statusCode": 200})


def test_echo_is_exactly_the_marker_and_never_the_token(handler: ModuleType) -> None:
    headers = {"sec-websocket-protocol": f"oecalc.v1, token.{CANARY}"}

    response = invoke(handler, make_event("$connect", headers=headers))

    assert response == {"statusCode": 200, "headers": ECHO}
    assert CANARY not in json.dumps(response)


def test_no_subprotocol_offered_gets_no_header(handler: ModuleType) -> None:
    assert invoke(handler, make_event("$connect")) == {"statusCode": 200}


def test_echo_is_returned_even_when_publishing_fails(handler: ModuleType, publisher: FakePublisher) -> None:
    publisher.fail = True

    response = invoke(handler, make_event("$connect", headers=ECHO))

    assert response["headers"] == ECHO


def test_disconnect_and_message_routes_never_echo(handler: ModuleType) -> None:
    offered = {"Sec-WebSocket-Protocol": "oecalc.v1"}

    assert invoke(handler, make_event("$disconnect", headers=offered)) == {"statusCode": 200}
    assert "headers" not in invoke(handler, make_event("calculate", body=message(), headers=offered))


def test_refused_connect_without_identity_has_no_echo(handler: ModuleType) -> None:
    assert invoke(handler, make_event("$connect", sub=None, headers=ECHO)) == {"statusCode": 403}


def test_the_handler_never_reads_the_header_by_name() -> None:
    source = HANDLER_PATH.read_text(encoding="utf-8").lower()

    assert "sec-websocket-protocol" not in source
    assert "log_event=true" not in source


@pytest.fixture(params=[None, "true"], ids=["default", "event_logging_requested"])
def event_logging_switch(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Requested before the `handler` fixture so the module is imported with the variable set."""
    if request.param is not None:
        monkeypatch.setenv("POWERTOOLS_LOGGER_LOG_EVENT", request.param)


@pytest.mark.usefixtures("event_logging_switch")
def test_a_canary_token_reaches_no_log_output_or_response(
    handler: ModuleType, log_stream: io.StringIO, capfd: pytest.CaptureFixture[str]
) -> None:
    handler.logger.setLevel("DEBUG")
    headers = {"Sec-WebSocket-Protocol": f"oecalc.v1, token.{CANARY}"}
    events = [
        make_event("$connect", headers=headers),
        make_event("$connect", sub=None, headers=headers),
        make_event("$disconnect", sub=None, headers=headers),
        make_event("calculate", body=message(), headers=headers),
        make_event("nonsense", headers=headers),
    ]

    responses = [invoke(handler, event) for event in events]

    captured = capfd.readouterr()
    assert log_stream.getvalue()
    assert CANARY not in json.dumps(responses)
    for output in (log_stream.getvalue(), captured.out, captured.err):
        assert CANARY not in output
        assert "Sec-WebSocket-Protocol" not in output


def test_xray_capture_of_responses_and_errors_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_lambda_powertools import Tracer

    seen: dict[str, Any] = {}

    def fake_capture(
        self: Tracer, lambda_handler: Any = None, capture_response: Any = None, capture_error: Any = None
    ) -> Any:
        seen.update(capture_response=capture_response, capture_error=capture_error)
        return lambda_handler if lambda_handler is not None else (lambda function: function)

    monkeypatch.setattr(Tracer, "capture_lambda_handler", fake_capture)
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-2",
        "TABLE_CALCULATIONS": "calculations-test",
        "TABLE_IDEMPOTENCY": "idempotency-test",
        "POWERTOOLS_TRACE_DISABLED": "true",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("EVENTS_HTTP_DOMAIN", raising=False)
    spec = importlib.util.spec_from_file_location("ws_handler_tracing", HANDLER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with mock_aws():
        spec.loader.exec_module(module)

    assert seen == {"capture_response": False, "capture_error": False}
