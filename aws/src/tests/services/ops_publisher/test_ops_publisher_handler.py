import importlib.util
import io
import json
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from boto3.dynamodb.types import TypeSerializer

from calc_core.application.ports.event_publisher import PublishResult

SUB = "c1d2e3f4-aaaa-4bbb-8ccc-123456789abc"
HANDLER_PATH = Path(__file__).parents[3] / "services" / "ops_publisher" / "handler.py"
_serializer = TypeSerializer()


@dataclass
class FakeContext:
    function_name: str = "ops-publisher"
    memory_limit_in_mb: int = 256
    invoked_function_arn: str = "arn:aws:lambda:us-east-2:000000000000:function:ops-publisher"
    aws_request_id: str = "req-1"

    def get_remaining_time_in_millis(self) -> int:
        return 10000


@dataclass
class FakePublisher:
    fail: bool = False
    calls: list[tuple[str, list[dict[str, Any]]]] = field(default_factory=list)

    deadlines: list[float | None] = field(default_factory=list)

    def publish(self, channel: str, events: list[dict[str, Any]], deadline: float | None = None) -> PublishResult:
        self.calls.append((channel, events))
        self.deadlines.append(deadline)
        if self.fail:
            raise RuntimeError("events API down")
        return PublishResult(published=len(events))

    def on(self, channel: str) -> list[dict[str, Any]]:
        return [event for name, events in self.calls if name == channel for event in events]


@pytest.fixture
def log_stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def publisher() -> FakePublisher:
    return FakePublisher()


@pytest.fixture
def handler(monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO, publisher: FakePublisher) -> Iterator[ModuleType]:
    for name, value in {
        "AWS_DEFAULT_REGION": "us-east-2",
        "TABLE_CALCULATIONS": "calculations-test",
        "TABLE_IDEMPOTENCY": "idempotency-test",
        "POWERTOOLS_SERVICE_NAME": "ops-publisher",
        "POWERTOOLS_TRACE_DISABLED": "true",
        "LOG_LEVEL": "INFO",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("EVENTS_HTTP_DOMAIN", raising=False)
    # Several services expose a module called `handler`: load this one by path, own name.
    spec = importlib.util.spec_from_file_location("ops_publisher_handler", HANDLER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.logger.registered_handler.setStream(log_stream)
    monkeypatch.setattr(module, "_publisher", publisher)
    yield module
    sys.modules.pop(spec.name, None)


def item(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "userId": SUB,
        "sk": "2026-10-15T10:00:00Z#tx-1",
        "txId": "tx-1",
        "a": Decimal("6"),
        "b": Decimal("3"),
        "op": "DIVIDE",
        "result": Decimal("2"),
        "status": "OK",
        "errorCode": None,
        "source": "single",
        "createdAt": "2026-10-15T10:00:00Z",
    }
    values.update(overrides)
    return values


def record(sequence: str, new_image: dict[str, Any] | None, name: str = "INSERT") -> dict[str, Any]:
    stream: dict[str, Any] = {"SequenceNumber": sequence, "StreamViewType": "NEW_IMAGE"}
    if new_image is not None:
        stream["NewImage"] = {key: _serializer.serialize(value) for key, value in new_image.items()}
    return {"eventID": f"event-{sequence}", "eventName": name, "dynamodb": stream}


def invoke(handler: ModuleType, *records: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = handler.lambda_handler({"Records": list(records)}, FakeContext())
    return result


def test_graphql_record_is_published_with_graphql_transport(handler: ModuleType, publisher: FakePublisher) -> None:
    response = invoke(handler, record("1", item()))

    assert response == {"batchItemFailures": []}
    assert publisher.on("/ops/operations") == [
        {
            "type": "operation",
            "txId": "tx-1",
            "user": "c1d2e3f4...",
            "a": "6",
            "b": "3",
            "op": "DIVIDE",
            "result": "2",
            "errorCode": None,
            "status": "OK",
            "transport": "graphql",
            "createdAt": "2026-10-15T10:00:00Z",
        }
    ]
    assert publisher.on("/ops/errors") == []


def test_ws_record_has_websocket_transport_and_unknown_source_is_kept(
    handler: ModuleType, publisher: FakePublisher
) -> None:
    invoke(
        handler,
        record("1", item(source="ws")),
        record("2", item(txId="tx-2", source="batch")),
    )

    transports = [event["transport"] for event in publisher.on("/ops/operations")]
    assert transports == ["websocket", "batch"]
    assert len(publisher.calls) == 1


def test_error_goes_to_both_channels(handler: ModuleType, publisher: FakePublisher) -> None:
    failed = item(
        txId="tx-2",
        b=Decimal("0"),
        result=None,
        status="ERROR",
        errorCode="DIVIDE_BY_ZERO",
    )

    invoke(handler, record("1", item()), record("2", failed))

    assert [event["txId"] for event in publisher.on("/ops/operations")] == ["tx-1", "tx-2"]
    errors = publisher.on("/ops/errors")
    assert [event["txId"] for event in errors] == ["tx-2"]
    assert errors[0]["result"] is None
    assert errors[0]["errorCode"] == "DIVIDE_BY_ZERO"


def test_user_is_truncated_and_never_logged_in_full(
    handler: ModuleType, publisher: FakePublisher, log_stream: io.StringIO
) -> None:
    invoke(handler, record("1", item()), record("2", item(a="x")))

    assert publisher.on("/ops/operations")[0]["user"] == "c1d2e3f4..."
    assert SUB not in log_stream.getvalue()


def test_numbers_keep_precision_as_strings(handler: ModuleType, publisher: FakePublisher) -> None:
    exact = item(a=Decimal("0.1"), b=Decimal("0.2"), op="ADD", result=Decimal("0.3"))

    invoke(handler, record("1", exact))

    event = publisher.on("/ops/operations")[0]
    assert (event["a"], event["b"], event["result"]) == ("0.1", "0.2", "0.3")
    json.dumps(event)


def test_publish_failure_does_not_fail_the_batch(
    handler: ModuleType, publisher: FakePublisher, log_stream: io.StringIO
) -> None:
    publisher.fail = True
    failed = item(txId="tx-2", result=None, status="ERROR", errorCode="DIVIDE_BY_ZERO")

    response = invoke(handler, record("1", item()), record("2", failed))

    assert response == {"batchItemFailures": []}
    logs = log_stream.getvalue()
    assert "events not published" in logs
    assert "tx-1" in logs
    assert "tx-2" in logs


def test_partial_publish_result_is_logged(
    handler: ModuleType, monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO
) -> None:
    class Partial:
        def publish(self, channel: str, events: list[dict[str, Any]], deadline: float | None = None) -> PublishResult:
            return PublishResult(published=0, failed=len(events))

    monkeypatch.setattr(handler, "_publisher", Partial())

    response = invoke(handler, record("1", item()))

    assert response == {"batchItemFailures": []}
    assert "some events not published" in log_stream.getvalue()


@pytest.mark.parametrize(
    "bad",
    [
        item(a="1"),
        item(op="POWER"),
        item(status="MAYBE"),
        item(txId=""),
        item(userId=None),
        item(source=None),
        item(txId="x" * 500),
        item(result="2"),
    ],
)
def test_malformed_record_publishes_the_ones_before_and_fails_it_and_the_rest(
    handler: ModuleType, publisher: FakePublisher, log_stream: io.StringIO, bad: dict[str, Any]
) -> None:
    response = invoke(
        handler,
        record("10", item(txId="tx-a")),
        record("11", bad),
        record("12", item(txId="tx-b")),
    )

    assert response == {"batchItemFailures": [{"itemIdentifier": "11"}, {"itemIdentifier": "12"}]}
    assert [event["txId"] for event in publisher.on("/ops/operations")] == ["tx-a"]
    assert "malformed record" in log_stream.getvalue()


def test_record_without_new_image_or_with_bad_attribute_is_reported(
    handler: ModuleType, publisher: FakePublisher
) -> None:
    broken = record("2", item())
    broken["dynamodb"]["NewImage"]["a"] = {"Q": "1"}

    response = invoke(handler, record("1", None), broken)

    assert response == {"batchItemFailures": [{"itemIdentifier": "1"}, {"itemIdentifier": "2"}]}
    assert publisher.calls == []


@pytest.mark.parametrize("raw", ["NaN", "Infinity", "1E+999999"])
def test_non_finite_or_extreme_numbers_are_reported(handler: ModuleType, raw: str) -> None:
    bad = record("1", item())
    bad["dynamodb"]["NewImage"]["a"] = {"N": raw}

    assert invoke(handler, bad) == {"batchItemFailures": [{"itemIdentifier": "1"}]}


def test_record_without_sequence_number_falls_back_to_event_id(handler: ModuleType) -> None:
    bad = record("1", item(op="POWER"))
    del bad["dynamodb"]["SequenceNumber"]

    assert invoke(handler, bad) == {"batchItemFailures": [{"itemIdentifier": "event-1"}]}


def test_non_insert_records_and_garbage_are_ignored(handler: ModuleType, publisher: FakePublisher) -> None:
    response = handler.lambda_handler(
        {"Records": [record("1", item(), "MODIFY"), record("2", None, "REMOVE"), "junk"]},
        FakeContext(),
    )

    assert response == {"batchItemFailures": []}
    assert publisher.calls == []


def test_empty_batch_publishes_nothing(handler: ModuleType, publisher: FakePublisher) -> None:
    assert invoke(handler) == {"batchItemFailures": []}
    assert handler.lambda_handler({}, FakeContext()) == {"batchItemFailures": []}
    assert publisher.calls == []


def test_publish_calls_get_a_deadline_with_a_safety_margin(
    handler: ModuleType, publisher: FakePublisher, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(handler.time, "monotonic", lambda: 1000.0)

    invoke(handler, record("1", item()))

    # FakeContext reports 10 s left; the margin is 3 s.
    assert publisher.deadlines == [1007.0]


def test_deserialization_failure_logs_the_exception_type(handler: ModuleType, log_stream: io.StringIO) -> None:
    broken = record("1", item())
    broken["dynamodb"]["NewImage"]["a"] = {"Q": "1"}

    invoke(handler, broken)

    assert "cannot be deserialized (TypeError)" in log_stream.getvalue()
