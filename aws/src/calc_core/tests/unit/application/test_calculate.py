from datetime import UTC, datetime
from decimal import Decimal

import pytest

from calc_core.application.use_cases.calculate import CalculateCommand, CalculateUseCase
from calc_core.domain.errors import ValidationError
from calc_core.domain.models import CalcSource, CalcStatus, Calculation, ErrorCode, Operation

TX_ID = "3f2b8c1e-5d4a-4b7e-9c10-0a1b2c3d4e5f"
CORRELATION_ID = "9a8b7c6d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"
NOW = datetime(2026, 10, 6, 12, 30, 45, 123456, tzinfo=UTC)


class InMemoryCalculationRepository:
    def __init__(self) -> None:
        self.items: list[Calculation] = []

    def save(self, calculation: Calculation) -> None:
        self.items.append(calculation)


def make_command(**overrides: object) -> CalculateCommand:
    values: dict[str, object] = {
        "user_id": "user-sub-1",
        "tx_id": TX_ID,
        "a": Decimal(10),
        "b": Decimal(2),
        "op": Operation.DIVIDE,
        "correlation_id": CORRELATION_ID,
    }
    values.update(overrides)
    return CalculateCommand(**values)  # type: ignore[arg-type]


@pytest.fixture
def repository() -> InMemoryCalculationRepository:
    return InMemoryCalculationRepository()


@pytest.fixture
def use_case(repository: InMemoryCalculationRepository) -> CalculateUseCase:
    return CalculateUseCase(repository, clock=lambda: NOW)


def test_stores_one_single_calculation_per_call(
    use_case: CalculateUseCase, repository: InMemoryCalculationRepository
) -> None:
    calculation = use_case.execute(make_command())

    assert repository.items == [calculation]
    assert calculation.status is CalcStatus.OK
    assert calculation.result == Decimal(5)
    assert calculation.error_code is None
    assert calculation.source is CalcSource.SINGLE
    assert calculation.user_id == "user-sub-1"
    assert calculation.tx_id == TX_ID


def test_ws_command_stores_ws_source(use_case: CalculateUseCase, repository: InMemoryCalculationRepository) -> None:
    calculation = use_case.execute(make_command(source=CalcSource.WS))

    assert calculation.source is CalcSource.WS
    assert repository.items[0].source.value == "ws"


def test_created_at_is_iso_utc_with_milliseconds_and_z(use_case: CalculateUseCase) -> None:
    assert use_case.execute(make_command()).created_at == "2026-10-06T12:30:45.123Z"


def test_correlation_id_is_kept(use_case: CalculateUseCase) -> None:
    assert use_case.execute(make_command()).correlation_id == CORRELATION_ID


def test_divide_by_zero_is_stored_as_error(
    use_case: CalculateUseCase, repository: InMemoryCalculationRepository
) -> None:
    calculation = use_case.execute(make_command(b=Decimal(0)))

    assert repository.items == [calculation]
    assert calculation.status is CalcStatus.ERROR
    assert calculation.error_code is ErrorCode.DIVIDE_BY_ZERO
    assert calculation.result is None


def test_out_of_range_operand_is_a_stored_business_error(use_case: CalculateUseCase) -> None:
    calculation = use_case.execute(make_command(a=Decimal("1e16")))

    assert calculation.error_code is ErrorCode.INVALID_OPERAND


@pytest.mark.parametrize(
    "overrides",
    [
        {"tx_id": "not-a-uuid"},
        {"tx_id": TX_ID.upper()},
        {"user_id": ""},
        {"correlation_id": "nope"},
        {"a": Decimal("NaN")},
        {"b": Decimal("Infinity")},
        {"op": "POWER"},
        {"a": Decimal("1e200")},
        {"b": Decimal("1e-200")},
        {"a": Decimal("1" * 39)},
    ],
)
def test_invalid_command_stores_nothing_and_raises(
    use_case: CalculateUseCase,
    repository: InMemoryCalculationRepository,
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        use_case.execute(make_command(**overrides))

    assert repository.items == []
