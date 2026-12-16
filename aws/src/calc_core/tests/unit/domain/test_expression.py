from decimal import Decimal

import pytest

from calc_core.domain.expression import ParsedExpression, parse_expression
from calc_core.domain.models import Operation


@pytest.mark.parametrize(
    ("text", "op"),
    [
        ("3 + 4", Operation.ADD),
        ("3 - 4", Operation.SUBTRACT),
        ("3 * 4", Operation.MULTIPLY),
        ("3 x 4", Operation.MULTIPLY),
        ("3 / 4", Operation.DIVIDE),
    ],
)
def test_all_operators(text: str, op: Operation) -> None:
    assert parse_expression(text) == ParsedExpression(Decimal(3), op, Decimal(4))


def test_negative_and_decimal_operands_and_extra_spaces() -> None:
    parsed = parse_expression("  -1.5   +  2 ")
    assert parsed == ParsedExpression(Decimal("-1.5"), Operation.ADD, Decimal(2))


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("3 +", "expected"),
        ("+ 3", "expected"),
        ("3", "expected"),
        ("3 + 4 + 5", "expected"),
        ("3 ^ 4", "operator"),
        ("3 X 4", "operator"),
        ("a + 4", "operand"),
        ("3 + b", "operand"),
        ("NaN + 1", "operand"),
        ("1 / Infinity", "operand"),
        ("3+4", "expected"),
        ("1e200 + 1", "out of range"),
        ("1 + 1e-200", "out of range"),
        ("1e999999999 + 1", "out of range"),
        ("12345678901234567890123456789012345678901 + 1", "too many digits"),
    ],
)
def test_invalid_shapes_raise_value_error_naming_the_problem(text: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_expression(text)
