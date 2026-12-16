"""Operand rules shared by every entry point (GraphQL, WebSocket and CLI).

DynamoDB stores at most 38 significant digits with an adjusted exponent between -130 and 125;
anything else fails at write time, so it is rejected up front as a client error.
"""

from decimal import Decimal

from calc_core.domain.errors import ValidationError
from calc_core.domain.serialization import float_to_decimal, str_to_decimal

MAX_OPERAND_DIGITS = 38
MIN_ADJUSTED_EXPONENT = -130
MAX_ADJUSTED_EXPONENT = 125
MAX_INT_BITS = 130


def check_storable(value: Decimal, name: str) -> Decimal:
    """Return `value` when DynamoDB can store it; raise `ValidationError` otherwise."""
    if value == 0:
        return Decimal(0)
    if len(value.as_tuple().digits) > MAX_OPERAND_DIGITS:
        raise ValidationError(f"{name} has too many digits")
    if not MIN_ADJUSTED_EXPONENT <= value.adjusted() <= MAX_ADJUSTED_EXPONENT:
        raise ValidationError(f"{name} is out of range")
    return value


def to_operand(value: object, name: str, *, allow_text: bool = False) -> Decimal:
    """Convert a decoded JSON value to a storable `Decimal` (booleans are not numbers)."""
    if isinstance(value, bool):
        raise ValidationError(f"{name} must be a number")
    if isinstance(value, int):
        # Checked before conversion: huge integers are costly to convert and to print.
        if value.bit_length() > MAX_INT_BITS:
            raise ValidationError(f"{name} is out of range")
        return check_storable(Decimal(value), name)
    if isinstance(value, float):
        return check_storable(_float_operand(value, name), name)
    if allow_text and isinstance(value, str):
        try:
            return check_storable(str_to_decimal(value), name)
        except ValueError:
            raise ValidationError(f"{name} must be a finite number") from None
    raise ValidationError(f"{name} must be a number")


def _float_operand(value: float, name: str) -> Decimal:
    result = float_to_decimal(value)
    if not result.is_finite():
        raise ValidationError(f"{name} must be a finite number")
    return result
