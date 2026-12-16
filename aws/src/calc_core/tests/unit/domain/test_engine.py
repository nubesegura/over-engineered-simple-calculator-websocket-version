import decimal
from decimal import Decimal

import pytest

from calc_core.domain.engine import compute
from calc_core.domain.models import CalcStatus, ErrorCode, Operation


def ok(value: str) -> tuple[CalcStatus, Decimal | None, ErrorCode | None]:
    return CalcStatus.OK, Decimal(value), None


def error(code: ErrorCode) -> tuple[CalcStatus, Decimal | None, ErrorCode | None]:
    return CalcStatus.ERROR, None, code


def run(a: object, b: object, op: Operation | str) -> tuple[CalcStatus, Decimal | None, ErrorCode | None]:
    outcome = compute(a, b, op)
    return outcome.status, outcome.result, outcome.error_code


@pytest.mark.parametrize(
    ("a", "b", "op", "expected"),
    [
        (2, 3, Operation.ADD, "5"),
        (2, 3, Operation.SUBTRACT, "-1"),
        (2, 3, Operation.MULTIPLY, "6"),
        (10, 2, Operation.DIVIDE, "5"),
        ("1.5", "2.25", Operation.ADD, "3.75"),
        ("1.5", "2.25", Operation.MULTIPLY, "3.375"),
        (Decimal("-7.5"), 2, Operation.DIVIDE, "-3.75"),
        (100, 100, Operation.SUBTRACT, "0"),
        ("0.5", "0.5", Operation.SUBTRACT, "0"),
        (-1, 0, Operation.MULTIPLY, "0"),
        (50, 1, Operation.MULTIPLY, "50"),
        ("1E+3", 1, Operation.ADD, "1001"),
    ],
)
def test_four_operations(a: object, b: object, op: Operation, expected: str) -> None:
    assert run(a, b, op) == ok(expected)


def test_results_have_no_exponent_and_zero_is_unsigned() -> None:
    value = compute(50, 1, Operation.MULTIPLY).result
    assert value is not None
    assert str(value) == "50"
    zero = compute(-1, 0, Operation.MULTIPLY).result
    assert zero is not None
    assert str(zero) == "0"


def test_floats_are_converted_through_str() -> None:
    assert run(0.1, 0.2, Operation.ADD) == ok("0.3")


def test_divide_by_zero_is_a_result_not_an_exception() -> None:
    assert run(8, 0, Operation.DIVIDE) == error(ErrorCode.DIVIDE_BY_ZERO)
    assert run(0, "0.0", Operation.DIVIDE) == error(ErrorCode.DIVIDE_BY_ZERO)


@pytest.mark.parametrize("op", [Operation.ADD, Operation.SUBTRACT, Operation.MULTIPLY])
def test_zero_operand_is_fine_outside_division(op: Operation) -> None:
    assert run(1, 0, op)[0] is CalcStatus.OK


def test_operand_boundary_is_one_e15_inclusive() -> None:
    assert run(10**15, 1, Operation.ADD) == ok("1000000000000001")
    assert run(-(10**15), 1, Operation.ADD) == ok("-999999999999999")
    assert run("1000000000000000.0000000001", 1, Operation.ADD) == error(ErrorCode.INVALID_OPERAND)
    assert run(1, -(10**15) - 1, Operation.ADD) == error(ErrorCode.INVALID_OPERAND)


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity", "sNaN", float("nan"), float("inf"), "abc", "", None])
def test_non_finite_or_unparsable_operands_are_invalid(bad: object) -> None:
    assert run(bad, 1, Operation.ADD) == error(ErrorCode.INVALID_OPERAND)
    assert run(1, bad, Operation.ADD) == error(ErrorCode.INVALID_OPERAND)


@pytest.mark.parametrize("op", ["POWER", "", None, "add"])
def test_unknown_operation(op: object) -> None:
    assert run(1, 2, op) == error(ErrorCode.INVALID_OPERATION)  # type: ignore[arg-type]


def test_operation_may_be_given_as_its_string_value() -> None:
    assert run(1, 2, "ADD") == ok("3")


def test_quantizes_to_ten_decimals() -> None:
    assert run(1, 3, Operation.DIVIDE) == ok("0.3333333333")
    assert run(2, 3, Operation.DIVIDE) == ok("0.6666666667")


@pytest.mark.parametrize(
    ("a", "expected"),
    [
        ("0.00000000015", "0.0000000002"),  # tie rounds to the even neighbour (up)
        ("0.00000000025", "0.0000000002"),  # tie rounds to the even neighbour (down)
        ("0.00000000005", "0"),
        ("-0.00000000035", "-0.0000000004"),
    ],
)
def test_rounding_is_half_even(a: str, expected: str) -> None:
    assert run(a, 0, Operation.ADD) == ok(expected)


def test_large_products_survive_precision_and_quantization() -> None:
    big = 10**15
    assert run(big, big, Operation.MULTIPLY) == ok(str(10**30))
    status, value, _ = run("999999999999999.9999999999", "999999999999999.9999999999", Operation.MULTIPLY)
    assert status is CalcStatus.OK
    assert value is not None
    assert value.adjusted() == 29


def test_global_decimal_context_is_untouched() -> None:
    before = decimal.getcontext().prec
    compute(1, 3, Operation.DIVIDE)
    assert decimal.getcontext().prec == before


def test_largest_storable_quotient_is_ok() -> None:
    assert run(1, "1e-37", Operation.DIVIDE) == ok("1" + "0" * 37)


@pytest.mark.parametrize(
    ("a", "b"),
    [(1, "1e-38"), ("1e15", "1e-23"), (12345, "1e-35"), ("1e15", "1e-130")],
)
def test_quotient_dynamodb_cannot_store_is_an_invalid_operand_result(a: object, b: object) -> None:
    assert run(a, b, Operation.DIVIDE) == error(ErrorCode.INVALID_OPERAND)
