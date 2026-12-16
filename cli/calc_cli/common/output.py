"""Terminal output: result formatting, history table and redacted verbose trace."""

import json
import re
from collections.abc import Callable
from datetime import datetime
from decimal import Decimal
from typing import Any

from rich.console import Console
from rich.table import Table

REDACTED = "<redacted>"
_SENSITIVE_KEYS = {
    "authorization",
    "idtoken",
    "accesstoken",
    "refreshtoken",
    "password",
    "signature",
}
_JWT = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
MAX_SERVER_TEXT = 200
_SYMBOLS = {"ADD": "+", "SUBTRACT": "-", "MULTIPLY": "*", "DIVIDE": "/"}


def redact(value: Any) -> Any:
    """Copy of `value` with token-like fields and JWT strings replaced."""
    if isinstance(value, dict):
        return {
            key: REDACTED if str(key).lower() in _SENSITIVE_KEYS else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return _JWT.sub(REDACTED, value)
    return value


def verbose_trace(console: Console, correlation_id: str) -> Callable[[str, Any], None]:
    console.print(f"correlationId: {correlation_id}")

    def trace(label: str, content: Any) -> None:
        console.print(f"{label}: {json.dumps(redact(content), default=str)}", markup=False)

    return trace


def format_number(value: float) -> str:
    return format(Decimal(str(value)).normalize(), "f")


def clean_text(text: object) -> str:
    """Server-provided text without control characters, bounded in length."""
    return _CONTROL_CHARS.sub("", str(text))[:MAX_SERVER_TEXT]


def print_calculation(console: Console, item: dict[str, Any]) -> bool:
    """Print a calculation like `calc compute` does; return True when it succeeded."""
    ok: bool = item["status"] != "ERROR"
    shown = format_number(item["result"]) if ok else clean_text(item["errorCode"])
    console.print(shown, markup=False)
    console.print(f"txId: {item['txId']}", markup=False)
    return ok


def operation_symbol(op: str) -> str:
    return _SYMBOLS.get(op, op)


def format_operation(item: dict[str, Any]) -> str:
    symbol = operation_symbol(item["op"])
    return f"{format_number(item['a'])} {symbol} {format_number(item['b'])}"


def history_table(items: list[dict[str, Any]]) -> Table:
    table = Table("Date", "Operation", "Result / Error")
    for item in sorted(items, key=lambda entry: _parse_date(entry["createdAt"]), reverse=True):
        outcome = item["errorCode"] if item["status"] == "ERROR" else format_number(item["result"])
        table.add_row(item["createdAt"], format_operation(item), outcome)
    return table


def _parse_date(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))
