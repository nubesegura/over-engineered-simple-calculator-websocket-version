from collections.abc import Iterator
from decimal import Decimal
from typing import TYPE_CHECKING, Any

import boto3
import pytest
from moto import mock_aws

from calc_core.adapters.outbound.dynamodb_calculation_repository import (
    DynamoDbCalculationRepository,
)
from calc_core.application.use_cases.calculate import CalculateCommand
from calc_core.config.container import Settings, build_calculate_use_case
from calc_core.domain.errors import ValidationError
from calc_core.domain.models import CalcSource, CalcStatus, Calculation, ErrorCode, Operation

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.service_resource import DynamoDBServiceResource, Table

TABLE = "calculations-test"
TX_ID = "3f2b8c1e-5d4a-4b7e-9c10-0a1b2c3d4e5f"
CORRELATION_ID = "9a8b7c6d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"


@pytest.fixture
def resource() -> Iterator["DynamoDBServiceResource"]:
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-2")
        dynamodb.create_table(
            TableName=TABLE,
            KeySchema=[
                {"AttributeName": "userId", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "userId", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        yield dynamodb


def make_calculation(**overrides: Any) -> Calculation:
    values: dict[str, Any] = {
        "tx_id": TX_ID,
        "user_id": "user-sub-1",
        "a": Decimal("10.5"),
        "b": Decimal(2),
        "op": Operation.DIVIDE,
        "result": Decimal("5.25"),
        "status": CalcStatus.OK,
        "error_code": None,
        "source": CalcSource.SINGLE,
        "created_at": "2026-10-06T12:30:45.123Z",
        "correlation_id": CORRELATION_ID,
    }
    values.update(overrides)
    return Calculation(**values)


def only_item(table: "Table") -> dict[str, Any]:
    items = table.scan()["Items"]
    assert len(items) == 1
    return dict(items[0])


def test_ok_item_shape(resource: "DynamoDBServiceResource") -> None:
    DynamoDbCalculationRepository(resource.Table(TABLE)).save(make_calculation())

    item = only_item(resource.Table(TABLE))
    assert item == {
        "userId": "user-sub-1",
        "sk": f"2026-10-06T12:30:45.123Z#{TX_ID}",
        "txId": TX_ID,
        "a": Decimal("10.5"),
        "b": Decimal(2),
        "op": "DIVIDE",
        "result": Decimal("5.25"),
        "status": "OK",
        "source": "single",
        "createdAt": "2026-10-06T12:30:45.123Z",
        "correlationId": CORRELATION_ID,
    }


def test_error_item_has_error_code_and_no_result(resource: "DynamoDBServiceResource") -> None:
    calculation = make_calculation(
        b=Decimal(0),
        result=None,
        status=CalcStatus.ERROR,
        error_code=ErrorCode.DIVIDE_BY_ZERO,
    )
    DynamoDbCalculationRepository(resource.Table(TABLE)).save(calculation)

    item = only_item(resource.Table(TABLE))
    assert item["status"] == "ERROR"
    assert item["errorCode"] == "DIVIDE_BY_ZERO"
    assert "result" not in item


def test_batch_id_is_stored_only_when_present(resource: "DynamoDBServiceResource") -> None:
    calculation = make_calculation(source=CalcSource.BATCH, batch_id="b-0123456789ab")
    DynamoDbCalculationRepository(resource.Table(TABLE)).save(calculation)

    assert only_item(resource.Table(TABLE))["batchId"] == "b-0123456789ab"


def test_container_wires_the_use_case_to_the_configured_table(
    resource: "DynamoDBServiceResource",
) -> None:
    use_case = build_calculate_use_case(Settings(table_calculations=TABLE, table_idempotency="idem"), resource=resource)

    use_case.execute(CalculateCommand("user-sub-1", TX_ID, Decimal(1), Decimal(2), Operation.ADD, CORRELATION_ID))

    item = only_item(resource.Table(TABLE))
    assert item["result"] == Decimal(3)
    assert all(not isinstance(v, float) for v in item.values())


def test_settings_fail_fast_when_a_table_name_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TABLE_CALCULATIONS", TABLE)
    monkeypatch.delenv("TABLE_IDEMPOTENCY", raising=False)
    with pytest.raises(ValidationError, match="TABLE_IDEMPOTENCY"):
        Settings.from_env()
