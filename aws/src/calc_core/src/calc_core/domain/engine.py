"""Exact decimal arithmetic. Business errors are returned as results, never raised."""

from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation

from calc_core.domain.errors import ValidationError
from calc_core.domain.models import CalcResult, CalcStatus, ErrorCode, Operation
from calc_core.domain.operands import check_storable

MAX_OPERAND = Decimal("1e15")
_DECIMALS = Decimal("1e-10")
_PRECISION = 34

# A local context keeps the process-wide decimal context untouched.
_CONTEXT = Context(prec=_PRECISION, rounding=ROUND_HALF_EVEN)


def compute(a: object, b: object, op: Operation | str) -> CalcResult:
    """Compute `a op b`; operands may be Decimal, int, float or str (floats go through `str`)."""
    left, right = _to_operand(a), _to_operand(b)
    if left is None or right is None:
        return _error(ErrorCode.INVALID_OPERAND)
    try:
        operation = Operation(op)
    except ValueError:
        return _error(ErrorCode.INVALID_OPERATION)
    if operation is Operation.DIVIDE and right == 0:
        return _error(ErrorCode.DIVIDE_BY_ZERO)
    result = _tidy(_apply(operation, left, right))
    try:
        check_storable(result, "result")
    except ValidationError:
        # In-range operands can still give a quotient DynamoDB cannot store (1 / 1e-38).
        return _error(ErrorCode.INVALID_OPERAND)
    return CalcResult(CalcStatus.OK, result)


def _to_operand(value: object) -> Decimal | None:
    try:
        operand = Decimal(str(value))
    except InvalidOperation:
        return None
    if not operand.is_finite() or abs(operand) > MAX_OPERAND:
        return None
    return operand


def _apply(operation: Operation, a: Decimal, b: Decimal) -> Decimal:
    if operation is Operation.ADD:
        return _CONTEXT.add(a, b)
    if operation is Operation.SUBTRACT:
        return _CONTEXT.subtract(a, b)
    if operation is Operation.MULTIPLY:
        return _CONTEXT.multiply(a, b)
    return _CONTEXT.divide(a, b)


def _tidy(value: Decimal) -> Decimal:
    """Round to 10 decimals, strip trailing zeros and avoid exponent notation."""
    exponent = value.as_tuple().exponent
    # Quantizing only when needed: after rounding to 34 digits, a value with more than 10
    # decimals has at most 23 integer digits, so the quantized result always fits.
    if isinstance(exponent, int) and exponent < -10:
        value = value.quantize(_DECIMALS, context=_CONTEXT)
    if value == 0:
        return Decimal(0)
    return Decimal(format(value.normalize(context=_CONTEXT), "f"))


def _error(code: ErrorCode) -> CalcResult:
    return CalcResult(CalcStatus.ERROR, None, code)
