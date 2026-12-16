"""Identifier generators and validators; every id uses only `[a-z0-9-]`."""

import re
import secrets
import uuid

_UUID_V4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_BATCH_ID = re.compile(r"b-[0-9a-f]{12}")
_CHUNK_ID = re.compile(r"c-[0-9]{4}")
_BATCH_TX_ID = re.compile(r"b-[0-9a-f]{12}-[0-9]{5}")
_WORKER_ID = re.compile(r"[a-z0-9-]{3,32}")


def generate_tx_id() -> str:
    return str(uuid.uuid4())


def generate_correlation_id() -> str:
    return str(uuid.uuid4())


def generate_batch_id() -> str:
    return f"b-{secrets.token_hex(6)}"


def generate_chunk_id(index: int) -> str:
    return f"c-{_padded(index, 4)}"


def generate_batch_tx_id(batch_id: str, index: int) -> str:
    if not is_valid_batch_id(batch_id):
        raise ValueError("invalid batch id")
    return f"{batch_id}-{_padded(index, 5)}"


def is_valid_tx_id(value: str) -> bool:
    return _UUID_V4.fullmatch(value) is not None


def is_valid_correlation_id(value: str) -> bool:
    return _UUID_V4.fullmatch(value) is not None


def is_valid_batch_id(value: str) -> bool:
    return _BATCH_ID.fullmatch(value) is not None


def is_valid_chunk_id(value: str) -> bool:
    return _CHUNK_ID.fullmatch(value) is not None


def is_valid_batch_tx_id(value: str) -> bool:
    return _BATCH_TX_ID.fullmatch(value) is not None


def is_valid_worker_id(value: str) -> bool:
    return _WORKER_ID.fullmatch(value) is not None


def _padded(index: int, width: int) -> str:
    if not 0 <= index < 10**width:
        raise ValueError(f"index must be between 0 and {10**width - 1}")
    return str(index).zfill(width)
