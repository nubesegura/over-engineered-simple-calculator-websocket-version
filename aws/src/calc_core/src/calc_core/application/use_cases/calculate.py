"""Use case: validate, compute and store one single calculation."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal

from calc_core.application.ports.calculation_repository import CalculationRepository
from calc_core.domain import ids
from calc_core.domain.engine import compute
from calc_core.domain.errors import ValidationError
from calc_core.domain.models import CalcSource, Calculation, Operation
from calc_core.domain.operands import check_storable

Clock = Callable[[], datetime]


@dataclass(frozen=True)
class CalculateCommand:
    user_id: str
    tx_id: str
    a: Decimal
    b: Decimal
    op: Operation
    correlation_id: str
    source: CalcSource = CalcSource.SINGLE


class CalculateUseCase:
    def __init__(self, repository: CalculationRepository, clock: Clock) -> None:
        self._repository = repository
        self._clock = clock

    def execute(self, command: CalculateCommand) -> Calculation:
        validate_command(command)
        outcome = compute(command.a, command.b, command.op)
        calculation = Calculation(
            tx_id=command.tx_id,
            user_id=command.user_id,
            a=command.a,
            b=command.b,
            op=command.op,
            result=outcome.result,
            status=outcome.status,
            error_code=outcome.error_code,
            source=command.source,
            created_at=_format_timestamp(self._clock()),
            correlation_id=command.correlation_id,
        )
        self._repository.save(calculation)
        return calculation


def validate_command(command: CalculateCommand) -> None:
    if not command.user_id:
        raise ValidationError("user id is required")
    if not ids.is_valid_tx_id(command.tx_id):
        raise ValidationError("txId must be a lowercase UUID v4")
    if not ids.is_valid_correlation_id(command.correlation_id):
        raise ValidationError("correlationId must be a lowercase UUID v4")
    if not isinstance(command.op, Operation):
        raise ValidationError("op must be one of ADD, SUBTRACT, MULTIPLY, DIVIDE")
    if not (command.a.is_finite() and command.b.is_finite()):
        raise ValidationError("operands must be finite numbers")
    check_storable(command.a, "a")
    check_storable(command.b, "b")


def idempotency_payload(command: CalculateCommand) -> dict[str, str]:
    """The request identity Powertools hashes: same user and txId must carry the same operands."""
    return {
        "sub": command.user_id,
        "txId": command.tx_id,
        "a": str(command.a),
        "b": str(command.b),
        "op": command.op.value,
    }


def _format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
