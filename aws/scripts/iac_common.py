"""Helpers shared by the deploy scripts: stack registry, parameter files, AWS clients and a command runner.

Nothing here prints or stores a resolved identifier.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

CLOUDFORMATION_DIR = Path(__file__).resolve().parents[1] / "cloudformation"
REGISTRY_PATH = CLOUDFORMATION_DIR / "templates" / "stacks.json"
ENVIRONMENTS = ("dev", "prod")

CONNECT_TIMEOUT_SECONDS = 5
READ_TIMEOUT_SECONDS = 20
MAX_ATTEMPTS = 3
DEFAULT_MAX_PAGES = 100
_ERROR_CODE = re.compile(r"[A-Za-z]{1,64}")


class ScriptError(Exception):
    """A failure whose message is safe to print: it never carries an identifier or a secret."""


class PageLimitError(ScriptError):
    """A paginated listing did not end within the page cap (fail closed)."""


def aws_error_code(error: ClientError | BotoCoreError) -> str:
    """The error code of a ``ClientError`` (letters only, at most 64), else the class name; never the message."""
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        if isinstance(code, str) and _ERROR_CODE.fullmatch(code):
            return code
    return type(error).__name__


def paginate(
    call: Callable[..., dict[str, Any]],
    items: str,
    *,
    request: str = "NextToken",
    response: str = "NextToken",
    max_pages: int = DEFAULT_MAX_PAGES,
    **kwargs: Any,
) -> Iterator[Any]:
    """Items of a paginated listing; ``request`` and ``response`` name the token fields.

    Raises ``PageLimitError`` when the listing is still going after ``max_pages`` pages (a repeated token must not
    spin until the job times out). AWS errors propagate: each caller words them.
    """
    token: str | None = None
    for _ in range(max_pages):
        page = call(**kwargs, **({request: token} if token else {}))
        yield from page.get(items, [])
        token = page.get(response)
        if not token:
            return
    raise PageLimitError("paginated listing did not end")


def load_registry(path: Path = REGISTRY_PATH) -> dict[str, Any]:
    """Read ``stacks.json``."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ScriptError("stack registry must be a JSON object")
    return data


def load_parameters(
    env: str, *, registry: dict[str, Any] | None = None, base: Path = CLOUDFORMATION_DIR
) -> dict[str, str]:
    """Return the ``Parameters`` map of the parameter file of ``env``."""
    if env not in ENVIRONMENTS:
        raise ScriptError("environment must be dev or prod")
    registry = load_registry() if registry is None else registry
    document = json.loads((base / registry["environments"][env]["parameters"]).read_text(encoding="utf-8"))
    parameters = document.get("Parameters")
    if not isinstance(parameters, dict) or not all(isinstance(value, str) for value in parameters.values()):
        raise ScriptError("parameter file must hold a Parameters map of strings")
    return parameters


def read_outputs_file(path: str) -> dict[str, str]:
    """The ``client_config`` map that ``terragrunt output -json client_config`` wrote; the content is never printed."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError, ValueError:
        raise ScriptError("the outputs file cannot be read") from None
    if not isinstance(data, dict) or not all(isinstance(value, str) for value in data.values()):
        raise ScriptError("the outputs file is not a map of texts")
    return data


def aws_client(service: str, region: str) -> Any:
    """A boto3 client with bounded timeouts and retries (no call waits forever)."""
    config = Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": MAX_ATTEMPTS, "mode": "standard"},
    )
    return boto3.client(service, region_name=region, config=config)


def run_command(args: Sequence[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    """Run a fixed argument list (never a shell) and capture its output; the caller sanitizes it before printing."""
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ScriptError(f"command '{args[0]}' timed out after {timeout} seconds") from None
    except OSError:
        raise ScriptError(f"command '{args[0]}' could not be started") from None
