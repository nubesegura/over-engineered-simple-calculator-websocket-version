"""Decimal conversions. Floats exist only at the GraphQL boundary (`decimal_to_float`)."""

from decimal import Decimal, InvalidOperation


def decimal_to_str(value: Decimal) -> str:
    return format(value, "f")


def decimal_to_float(value: Decimal) -> float:
    return float(value)


def float_to_decimal(value: float) -> Decimal:
    """Convert through the shortest repr so `0.1` stays `0.1`."""
    return Decimal(str(value))


def str_to_decimal(text: str) -> Decimal:
    try:
        value = Decimal(text)
    except InvalidOperation:
        raise ValueError(f"not a decimal number: {text!r}") from None
    if not value.is_finite():
        raise ValueError(f"not a finite decimal number: {text!r}")
    return value
