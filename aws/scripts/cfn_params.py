"""Parameter list of the root stack: parameter file values plus the values resolved at run time."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path

from iac_common import ScriptError

# A domain-like value (host with a dot and a letter-only suffix), an account id or an ARN never belongs in a file.
_DOMAIN_LIKE = re.compile(r"(?i)^(?:[a-z0-9-]+\.)+[a-z]{2,}$")
_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")

ParameterList = list[dict[str, str]]


def _check_file_value(key: str, value: str) -> None:
    if _DOMAIN_LIKE.fullmatch(value) or _ACCOUNT_ID.search(value) or value.startswith("arn:"):
        raise ScriptError(f"parameter '{key}' of the parameter file holds a domain, an account id or an ARN")


def build_parameters(file_values: Mapping[str, str], runtime_values: Mapping[str, str]) -> ParameterList:
    """Merge both sources into the ``ParameterKey``/``ParameterValue`` list of CloudFormation."""
    for key, value in file_values.items():
        _check_file_value(key, value)
    overlap = sorted(set(file_values) & set(runtime_values))
    if overlap:
        raise ScriptError(f"run-time values cannot override the parameter file: {', '.join(overlap)}")
    merged = {**file_values, **runtime_values}
    return [{"ParameterKey": key, "ParameterValue": value} for key, value in merged.items()]


def write_parameters_file(path: Path, parameters: ParameterList) -> None:
    """Write the list as JSON readable only by the owner (the file holds resolved values; it is never uploaded)."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(parameters, handle)
