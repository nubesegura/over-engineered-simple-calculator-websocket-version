"""Domain models shared by the engine, the use cases and the adapters."""

from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum


class Operation(StrEnum):
    ADD = "ADD"
    SUBTRACT = "SUBTRACT"
    MULTIPLY = "MULTIPLY"
    DIVIDE = "DIVIDE"


class CalcStatus(StrEnum):
    OK = "OK"
    ERROR = "ERROR"


class ErrorCode(StrEnum):
    DIVIDE_BY_ZERO = "DIVIDE_BY_ZERO"
    INVALID_OPERAND = "INVALID_OPERAND"
    INVALID_OPERATION = "INVALID_OPERATION"


class CalcSource(StrEnum):
    SINGLE = "single"
    BATCH = "batch"
    WS = "ws"


@dataclass(frozen=True)
class CalcResult:
    status: CalcStatus
    result: Decimal | None = None
    error_code: ErrorCode | None = None


@dataclass(frozen=True)
class Calculation:
    tx_id: str
    user_id: str
    a: Decimal
    b: Decimal
    op: Operation
    result: Decimal | None
    status: CalcStatus
    error_code: ErrorCode | None
    source: CalcSource
    created_at: str
    correlation_id: str
    batch_id: str | None = None
