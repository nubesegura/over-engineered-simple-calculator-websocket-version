from decimal import Decimal

import pytest

from calc_core.domain import serialization


def test_decimal_round_trips_through_str_without_float_error() -> None:
    value = Decimal("0.1") + Decimal("0.2")
    text = serialization.decimal_to_str(value)
    assert text == "0.3"
    assert serialization.str_to_decimal(text) == Decimal("0.3")


def test_decimal_to_str_never_uses_exponent_notation() -> None:
    assert serialization.decimal_to_str(Decimal("1E+15")) == "1000000000000000"
    assert serialization.decimal_to_str(Decimal("1E-10")) == "0.0000000001"


def test_decimal_to_float_is_the_boundary_conversion() -> None:
    assert serialization.decimal_to_float(Decimal("2.5")) == 2.5


def test_float_to_decimal_goes_through_its_shortest_repr() -> None:
    assert serialization.float_to_decimal(0.1) == Decimal("0.1")


@pytest.mark.parametrize("text", ["", "abc", "NaN", "Infinity"])
def test_str_to_decimal_rejects_non_finite_or_invalid(text: str) -> None:
    with pytest.raises(ValueError, match="decimal"):
        serialization.str_to_decimal(text)
