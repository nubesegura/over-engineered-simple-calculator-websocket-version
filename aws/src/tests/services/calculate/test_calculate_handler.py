import importlib
import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from types import ModuleType
from typing import Any

import boto3
import pytest
from aws_lambda_powertools.utilities.idempotency.exceptions import (
    IdempotencyAlreadyInProgressError,
    IdempotencyPersistenceLayerError,
)
from botocore.exceptions import ClientError
from moto import mock_aws

TX_ID = "3f2b8c1e-5d4a-4b7e-9c10-0a1b2c3d4e5f"
CORRELATION_ID = "9a8b7c6d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"
SUB = "c1d2e3f4-aaaa-4bbb-8ccc-123456789abc"
TOKEN = "eyJraWQiOiJzZWNyZXQtdG9rZW4"  # noqa: S105 - fake value used to prove it is never logged
UUID_V4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


@dataclass
class FakeContext:
    function_name: str = "calculate"
    memory_limit_in_mb: int = 256
    invoked_function_arn: str = "arn:aws:lambda:us-east-2:000000000000:function:calculate"
    aws_request_id: str = "req-1"

    def get_remaining_time_in_millis(self) -> int:
        return 30000


@pytest.fixture
def log_stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def handler(monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO) -> Iterator[ModuleType]:
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-2",
        "TABLE_CALCULATIONS": "calculations-test",
        "TABLE_IDEMPOTENCY": "idempotency-test",
        "POWERTOOLS_SERVICE_NAME": "calculate",
        "POWERTOOLS_TRACE_DISABLED": "true",
        "LOG_LEVEL": "INFO",
    }.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        dynamodb = boto3.client("dynamodb")
        create_table(dynamodb, "calculations-test", "userId", "sk")
        create_table(dynamodb, "idempotency-test", "id", None)
        import handler as module  # layer-style: calc_core resolves as an installed package

        reloaded = importlib.reload(module)
        reloaded.logger.registered_handler.setStream(log_stream)  # tests read the JSON lines from here
        yield reloaded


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
    sub: str = SUB,
    tx_id: str = TX_ID,
    a: float = 10,
    b: float = 2,
    op: str = "DIVIDE",
    headers: dict[str, str] | None = None,
    claims: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "arguments": {"input": {"txId": tx_id, "a": a, "b": b, "op": op}},
        "identity": {
            "sub": sub,
            "username": "someone",
            "claims": {"token_use": "id"} if claims is None else claims,
        },
        "request": {
            "headers": {"authorization": TOKEN, "X-Correlation-Id": CORRELATION_ID} if headers is None else headers
        },
    }


def count_items(table: str) -> int:
    return int(boto3.client("dynamodb").scan(TableName=table, Select="COUNT")["Count"])


def test_first_call_stores_one_item_and_returns_the_calculation(handler: ModuleType) -> None:
    response = handler.lambda_handler(make_event(), FakeContext())

    assert response["txId"] == TX_ID
    assert (response["a"], response["b"], response["result"]) == (10.0, 2.0, 5.0)
    assert response["op"] == "DIVIDE"
    assert response["status"] == "OK"
    assert response["errorCode"] is None
    assert response["source"] == "single"
    assert response["createdAt"].endswith("Z")
    assert count_items("calculations-test") == 1


def test_stored_item_carries_the_correlation_id_and_no_float(handler: ModuleType) -> None:
    handler.lambda_handler(make_event(), FakeContext())

    item = boto3.resource("dynamodb").Table("calculations-test").scan()["Items"][0]
    assert item["correlationId"] == CORRELATION_ID
    assert item["userId"] == SUB
    assert all(not isinstance(value, float) for value in item.values())


def test_float_operands_are_converted_to_exact_decimals(handler: ModuleType) -> None:
    response = handler.lambda_handler(make_event(a=0.1, b=0.2, op="ADD"), FakeContext())

    assert response["status"] == "OK"
    item = boto3.resource("dynamodb").Table("calculations-test").scan()["Items"][0]
    assert (str(item["a"]), str(item["b"])) == ("0.1", "0.2")


def test_integer_operands_are_stored_unchanged(handler: ModuleType) -> None:
    handler.lambda_handler(make_event(a=7, b=3, op="ADD"), FakeContext())

    item = boto3.resource("dynamodb").Table("calculations-test").scan()["Items"][0]
    assert (str(item["a"]), str(item["b"])) == ("7", "3")


def test_same_payload_again_returns_the_original_and_writes_nothing(handler: ModuleType) -> None:
    first = handler.lambda_handler(make_event(), FakeContext())
    second = handler.lambda_handler(make_event(), FakeContext())

    assert second == first
    assert count_items("calculations-test") == 1


def test_different_payload_with_same_tx_id_is_an_idempotency_conflict(handler: ModuleType) -> None:
    handler.lambda_handler(make_event(), FakeContext())

    with pytest.raises(Exception, match="payload") as raised:
        handler.lambda_handler(make_event(b=4), FakeContext())

    assert type(raised.value).__name__ == "IDEMPOTENCY_CONFLICT"
    assert count_items("calculations-test") == 1


def test_same_tx_id_from_another_user_is_a_separate_calculation(handler: ModuleType) -> None:
    handler.lambda_handler(make_event(), FakeContext())
    handler.lambda_handler(make_event(sub="other-sub-0001"), FakeContext())

    assert count_items("calculations-test") == 2


def test_divide_by_zero_is_returned_and_stored_as_error(handler: ModuleType) -> None:
    response = handler.lambda_handler(make_event(b=0), FakeContext())

    assert response["status"] == "ERROR"
    assert response["errorCode"] == "DIVIDE_BY_ZERO"
    assert response["result"] is None
    assert count_items("calculations-test") == 1


def test_largest_storable_quotient_is_stored(handler: ModuleType) -> None:
    response = handler.lambda_handler(make_event(a=1, b=1e-37), FakeContext())

    assert response["status"] == "OK"
    assert count_items("calculations-test") == 1


@pytest.mark.parametrize(("a", "b"), [(1, 1e-38), (1e15, 1e-130)])
def test_unstorable_quotient_is_an_invalid_operand_error_not_a_failure(handler: ModuleType, a: float, b: float) -> None:
    response = handler.lambda_handler(make_event(a=a, b=b), FakeContext())

    assert response["status"] == "ERROR"
    assert response["errorCode"] == "INVALID_OPERAND"
    assert response["result"] is None
    assert count_items("calculations-test") == 1


@pytest.mark.parametrize(
    "event",
    [
        make_event(tx_id="not-a-uuid"),
        make_event(op="POWER"),
        make_event(a="1"),  # type: ignore[arg-type]
        make_event(a=1e200),
        make_event(b=1e-200),
        make_event(a=10**200),
        make_event(b=-1e200),
        make_event(a=True),
        {**make_event(), "arguments": {}},
    ],
)
def test_invalid_requests_are_rejected_without_storing_anything(handler: ModuleType, event: dict[str, Any]) -> None:
    with pytest.raises(Exception, match="Invalid request") as raised:
        handler.lambda_handler(event, FakeContext())

    assert type(raised.value).__name__ == "INVALID_REQUEST"
    assert count_items("calculations-test") == 0
    assert count_items("idempotency-test") == 0


def log_lines(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines() if line.startswith("{")]


def test_logs_carry_correlation_id_and_truncated_user_and_no_secrets(
    handler: ModuleType, log_stream: io.StringIO
) -> None:
    handler.lambda_handler(make_event(), FakeContext())

    lines = log_lines(log_stream)
    assert lines
    assert all(line["correlationId"] == CORRELATION_ID for line in lines)
    assert all(line["userId"] == SUB[:8] for line in lines)
    raw = json.dumps(lines)
    assert TOKEN not in raw
    assert SUB not in raw


def test_a_correlation_id_is_generated_when_the_header_is_missing(handler: ModuleType, log_stream: io.StringIO) -> None:
    handler.lambda_handler(make_event(headers={}), FakeContext())

    ids = {line["correlationId"] for line in log_lines(log_stream)}
    assert len(ids) == 1
    assert UUID_V4.fullmatch(ids.pop())
    item = boto3.resource("dynamodb").Table("calculations-test").scan()["Items"][0]
    assert UUID_V4.fullmatch(str(item["correlationId"]))


def test_large_integer_keeps_full_precision(handler: ModuleType) -> None:
    big = 2**53 + 1  # a float round trip would turn this into 2**53

    handler.lambda_handler(make_event(a=big, b=1, op="ADD"), FakeContext())

    item = boto3.resource("dynamodb").Table("calculations-test").scan()["Items"][0]
    assert str(item["a"]) == str(big)


class FailingUseCase:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def execute(self, command: Any) -> Any:
        raise self.error


@pytest.mark.parametrize(
    "error",
    [
        ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "db-detail"}},
            "PutItem",
        ),
        IdempotencyAlreadyInProgressError("db-detail"),
        IdempotencyPersistenceLayerError("db-detail", ValueError("db-detail")),
    ],
    ids=["dynamodb-client-error", "idempotency-in-progress", "idempotency-persistence"],
)
def test_unexpected_failures_become_a_generic_internal_error_and_are_logged(
    handler: ModuleType,
    log_stream: io.StringIO,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
) -> None:
    monkeypatch.setattr(handler, "_use_case", FailingUseCase(error))

    with pytest.raises(Exception, match="Internal error") as raised:
        handler.lambda_handler(make_event(), FakeContext())

    assert type(raised.value).__name__ == "INTERNAL_ERROR"
    assert "db-detail" not in str(raised.value)
    logged = [line for line in log_lines(log_stream) if line["message"] == "calculation failed"]
    assert len(logged) == 1
    assert logged[0]["level"] == "ERROR"
    assert "exception" in logged[0]
    assert TOKEN not in json.dumps(logged)


def test_missing_identity_is_an_invalid_request(handler: ModuleType, log_stream: io.StringIO) -> None:
    event = {key: value for key, value in make_event().items() if key != "identity"}

    with pytest.raises(Exception, match="Invalid request") as raised:
        handler.lambda_handler(event, FakeContext())

    assert type(raised.value).__name__ == "INVALID_REQUEST"
    assert any(line["level"] == "ERROR" for line in log_lines(log_stream))
    assert count_items("calculations-test") == 0


@pytest.mark.parametrize(
    "claims",
    [{"token_use": "access"}, {"token_use": ""}, {"token_use": None}, {"token_use": 5}, {}],
    ids=["access", "empty", "null", "number", "missing"],
)
def test_a_token_that_is_not_an_id_token_is_refused_without_storing_anything(
    handler: ModuleType, claims: dict[str, Any], log_stream: io.StringIO
) -> None:
    with pytest.raises(Exception, match="Unauthorized") as raised:
        handler.lambda_handler(make_event(claims=claims), FakeContext())

    assert type(raised.value).__name__ == "UNAUTHORIZED"
    assert count_items("calculations-test") == 0
    assert count_items("idempotency-test") == 0
    assert TOKEN not in log_stream.getvalue()


def test_an_identity_without_claims_is_refused(handler: ModuleType) -> None:
    event = make_event()
    del event["identity"]["claims"]

    with pytest.raises(Exception, match="Unauthorized") as raised:
        handler.lambda_handler(event, FakeContext())

    assert type(raised.value).__name__ == "UNAUTHORIZED"
    assert count_items("calculations-test") == 0


def test_out_of_range_operand_is_a_warning_not_an_error(handler: ModuleType, log_stream: io.StringIO) -> None:
    with pytest.raises(Exception, match="Invalid request"):
        handler.lambda_handler(make_event(a=1e200), FakeContext())

    levels = {line["level"] for line in log_lines(log_stream)}
    assert "WARNING" in levels
    assert "ERROR" not in levels
