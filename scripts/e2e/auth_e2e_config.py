"""Configuration of the authenticated e2e driver: defaults and the optional local `.env` file."""

from __future__ import annotations

import os
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent / ".env"
DEFAULT_OPS_GROUP = "ops"

CLIENTS = {
    "cognito": "cognito-idp",
    "logs": "logs",
    "cloudwatch": "cloudwatch",
}


def load_env_file(path: Path, environ: dict[str, str] | os._Environ[str]) -> None:
    """Set `E2E_*` variables from a local KEY=VALUE file; variables already set win; a missing file is fine."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.startswith("E2E_"):
            environ.setdefault(key, value.strip().strip("'\""))
