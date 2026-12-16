from decimal import Decimal

import pytest

from calc_core.domain.errors import ValidationError
from calc_core.domain.operands import check_storable, to_operand


@pytest.mark.parametrize("text", ["0", "0e-500", "1", "-1.5", "1e125", "1e-130", "9" * 38, "-" + "9" * 38])
def test_storable_values_pass_unchanged(text: str) -> None:
    assert check_storable(Decimal(text), "a") == Decimal(text)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("1e200", "a is out of range"),
        ("1e-200", "a is out of range"),
        ("1e126", "a is out of range"),
        ("1e-131", "a is out of range"),
        ("9" * 39, "a has too many digits"),
    ],
)
def test_values_dynamodb_cannot_store_are_rejected(text: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        check_storable(Decimal(text), "a")


@pytest.mark.parametrize(
    ("value", "expected"),
    [(3, Decimal(3)), (0.1, Decimal("0.1")), (-2.5, Decimal("-2.5")), (0, Decimal(0))],
)
def test_numbers_become_exact_decimals(value: object, expected: Decimal) -> None:
    assert to_operand(value, "a") == expected


@pytest.mark.parametrize("value", [True, None, [1], {"x": 1}, "1", 1e200, 10**200, 1e400, float("nan")])
def test_other_values_and_out_of_range_numbers_are_rejected(value: object) -> None:
    with pytest.raises(ValidationError):
        to_operand(value, "a")


def test_text_is_accepted_only_when_allowed() -> None:
    assert to_operand("1.25", "a", allow_text=True) == Decimal("1.25")
    for bad in ("abc", "NaN", "Infinity", "1e200", "1e999999999", "9" * 900):
        with pytest.raises(ValidationError):
            to_operand(bad, "a", allow_text=True)


@pytest.mark.parametrize("exponent", [130, 131, 4000])
def test_integers_over_the_bit_limit_are_rejected(exponent: int) -> None:
    with pytest.raises(ValidationError, match="a is out of range"):
        to_operand(2**exponent, "a")


def test_integer_at_the_bit_limit_is_checked_by_digits() -> None:
    with pytest.raises(ValidationError, match="a has too many digits"):
        to_operand(2**129, "a")
