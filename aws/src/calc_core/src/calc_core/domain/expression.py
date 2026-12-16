"""Parsing of the CLI expression `<a> <op> <b>`."""

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

from calc_core.domain.errors import ValidationError
from calc_core.domain.models import Operation
from calc_core.domain.operands import check_storable

_OPERATORS = {
    "+": Operation.ADD,
    "-": Operation.SUBTRACT,
    "*": Operation.MULTIPLY,
    "x": Operation.MULTIPLY,
    "/": Operation.DIVIDE,
}


@dataclass(frozen=True)
class ParsedExpression:
    a: Decimal
    op: Operation
    b: Decimal


def parse_expression(text: str) -> ParsedExpression:
    tokens = text.split()
    if not tokens:
        raise ValueError("expression is empty; expected '<a> <op> <b>'")
    if len(tokens) != 3:
        raise ValueError(f"expected '<a> <op> <b>' with 3 parts separated by spaces, got {len(tokens)}")
    left, symbol, right = tokens
    if symbol not in _OPERATORS:
        raise ValueError(f"unknown operator {symbol!r}; use one of + - * x /")
    return ParsedExpression(_operand(left), _OPERATORS[symbol], _operand(right))


def _operand(token: str) -> Decimal:
    try:
        value = Decimal(token)
    except InvalidOperation:
        raise ValueError(f"operand {token!r} is not a number") from None
    if not value.is_finite():
        raise ValueError(f"operand {token!r} is not a finite number")
    try:
        return check_storable(value, f"operand {token!r}")
    except ValidationError as error:
        raise ValueError(str(error)) from None
