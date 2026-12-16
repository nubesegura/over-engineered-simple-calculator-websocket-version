"""DynamoDB implementation of the calculation repository (Decimal only, never float)."""

from typing import TYPE_CHECKING, Any

from calc_core.domain.models import Calculation

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.service_resource import Table


class DynamoDbCalculationRepository:
    def __init__(self, table: "Table") -> None:
        self._table = table

    def save(self, calculation: Calculation) -> None:
        self._table.put_item(Item=_to_item(calculation))


def _to_item(calculation: Calculation) -> dict[str, Any]:
    item: dict[str, Any] = {
        "userId": calculation.user_id,
        "sk": f"{calculation.created_at}#{calculation.tx_id}",
        "txId": calculation.tx_id,
        "a": calculation.a,
        "b": calculation.b,
        "op": calculation.op.value,
        "status": calculation.status.value,
        "source": calculation.source.value,
        "createdAt": calculation.created_at,
        "correlationId": calculation.correlation_id,
    }
    optional: dict[str, Any] = {
        "result": calculation.result,
        "errorCode": calculation.error_code.value if calculation.error_code else None,
        "batchId": calculation.batch_id,
    }
    item.update({key: value for key, value in optional.items() if value is not None})
    return item
