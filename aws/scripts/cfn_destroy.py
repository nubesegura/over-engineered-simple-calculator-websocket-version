"""Destroy DEV: ``plan`` (default, deletes nothing) or ``destroy`` (deletes the root stack and its nested stacks).

Usage: ``python aws/scripts/cfn_destroy.py --mode plan|destroy`` with ``ROLE_ARN``, ``AWS_ACCOUNT_ID`` and, for
``destroy``, ``CONFIRM_REPOSITORY`` (the repository name typed by the owner) read from ``env:``. ``IAC_TOOL`` is never
read. The only mutating call is ``delete_stack`` on the root stack of the registry: CloudFormation deletes the nested
stacks with it, in the reverse order of creation (ApiStack, OpsStack, DataStack, SecurityStack), and nothing owned by
another repository (shared SSM names, shared pool, artifacts bucket) is a parameter of any call. Stack ids are masked
before use; the output names logical ids and status words only.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TextIO

from botocore.exceptions import BotoCoreError, ClientError

from front_checks import check_account, read_settings
from iac_common import PageLimitError, ScriptError, aws_client, aws_error_code, load_registry, paginate
from mask import Masker

ENVIRONMENT = "dev"
MODES = ("plan", "destroy")
NESTED_STACK_TYPE = "AWS::CloudFormation::Stack"
POLL_SECONDS = 30
MAX_POLLS = 230
MAX_PAGES = 50
IDENTITY_VARIABLES = ("ROLE_ARN", "AWS_ACCOUNT_ID")


class DestroyError(ScriptError):
    """The destroy stopped; the message names a check or a status, never an identifier."""


@dataclass(frozen=True)
class DestroyClients:
    """The AWS clients of the destroy (replaced by fakes in tests)."""

    sts: Any
    cloudformation: Any


@dataclass(frozen=True)
class Nested:
    """A nested stack of the root: logical id and (masked) stack id."""

    logical_id: str
    stack_id: str


def build_clients(region: str) -> DestroyClients:
    """Real clients with bounded timeouts."""
    return DestroyClients(sts=aws_client("sts", region), cloudformation=aws_client("cloudformation", region))


def check_destroy_identity(environ: Mapping[str, str], sts: Any, masker: Masker) -> None:
    """Required identity variables and the account check; no ``IAC_TOOL`` involved."""
    settings = read_settings(environ, IDENTITY_VARIABLES, masker)
    check_account(sts, settings["AWS_ACCOUNT_ID"], masker)


def _is_missing(error: ClientError) -> bool:
    details = error.response.get("Error", {})
    return details.get("Code") == "ValidationError" and "does not exist" in details.get("Message", "")


def _describe(cloudformation: Any, stack: str) -> dict[str, Any] | None:
    """The stack description, or ``None`` when the stack does not exist."""
    try:
        stacks = cloudformation.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as error:
        if _is_missing(error):
            return None
        raise DestroyError(f"stack lookup failed ({aws_error_code(error)})") from None
    except BotoCoreError as error:
        raise DestroyError(f"stack lookup failed ({aws_error_code(error)})") from None
    return dict(stacks[0]) if stacks else None


def _nested_stacks(cloudformation: Any, root: str, order: Sequence[str], masker: Masker) -> list[Nested]:
    try:
        resources = list(
            paginate(cloudformation.list_stack_resources, "StackResourceSummaries", max_pages=MAX_PAGES, StackName=root)
        )
    except PageLimitError:
        raise DestroyError("stack resource listing did not end") from None
    except (ClientError, BotoCoreError) as error:
        raise DestroyError(f"stack resource listing failed ({aws_error_code(error)})") from None
    nested = [
        Nested(item["LogicalResourceId"], item.get("PhysicalResourceId", ""))
        for item in resources
        if item.get("ResourceType") == NESTED_STACK_TYPE
    ]
    for item in nested:
        masker.mask(item.stack_id)
    rank = {logical_id: index for index, logical_id in enumerate(order)}
    return sorted(nested, key=lambda item: (rank.get(item.logical_id, len(rank)), item.logical_id))


def plan(clients: DestroyClients, registry: Mapping[str, Any], masker: Masker) -> tuple[bool, list[Nested]]:
    """Describe what a destroy would delete; changes nothing. Returns ``(root_exists, nested in delete order)``."""
    root = registry["environments"][ENVIRONMENT]["rootStack"]
    description = _describe(clients.cloudformation, root)
    if description is None:
        return False, []
    masker.mask(str(description.get("StackId", "")))
    if description.get("EnableTerminationProtection"):
        raise DestroyError("the root stack has termination protection; dev must not (parameters)")
    order = [stack["logicalId"] for stack in reversed(registry["nestedStacks"])]
    return True, _nested_stacks(clients.cloudformation, root, order, masker)


def _wait_deleted(cloudformation: Any, stack: str, sleep: Callable[[float], None]) -> None:
    for _ in range(MAX_POLLS):
        description = _describe(cloudformation, stack)
        status = "" if description is None else str(description.get("StackStatus", ""))
        if description is None or status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise DestroyError("the root stack delete failed (DELETE_FAILED)")
        sleep(POLL_SECONDS)
    raise DestroyError("the root stack delete did not finish in time")


def destroy(
    clients: DestroyClients, registry: Mapping[str, Any], masker: Masker, sleep: Callable[[float], None]
) -> list[str]:
    """Delete the root stack and wait; return the report lines (logical ids and status words)."""
    root_exists, nested = plan(clients, registry, masker)
    if not root_exists:
        return ["root stack: not found, nothing to delete"]
    root = registry["environments"][ENVIRONMENT]["rootStack"]
    try:
        clients.cloudformation.delete_stack(StackName=root)
    except (ClientError, BotoCoreError) as error:
        raise DestroyError(f"stack delete failed ({aws_error_code(error)})") from None
    _wait_deleted(clients.cloudformation, root, sleep)
    lines = []
    for item in nested:
        remaining = _describe(clients.cloudformation, item.stack_id)
        if remaining is not None and remaining.get("StackStatus") != "DELETE_COMPLETE":
            raise DestroyError(f"nested stack {item.logical_id} was not deleted")
        lines.append(f"{item.logical_id}: deleted")
    return [*lines, "root stack: deleted"]


def plan_lines(root_exists: bool, nested: Sequence[Nested]) -> list[str]:
    """Report lines of ``plan``."""
    if not root_exists:
        return ["root stack: not found, nothing would be deleted"]
    return ["root stack: would be deleted", *(f"{item.logical_id}: would be deleted" for item in nested)]


def check_confirmation(environ: Mapping[str, str], registry: Mapping[str, Any]) -> None:
    """``destroy`` needs the repository name typed exactly; the typed value is never echoed."""
    if environ.get("CONFIRM_REPOSITORY", "").strip() != registry["repository"]:
        raise DestroyError("destroy requires the repository name typed in CONFIRM_REPOSITORY")


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    clients: DestroyClients | None = None,
    out: TextIO | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Entry point. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Destroy DEV")
    parser.add_argument("--mode", choices=MODES, default="plan")
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    stream = sys.stdout if out is None else out
    masker = Masker(out=stream, environ=environ)
    registry = load_registry()
    try:
        if args.mode == "destroy":
            check_confirmation(environ, registry)
        run_clients = clients or build_clients(registry["environments"][ENVIRONMENT]["region"])
        check_destroy_identity(environ, run_clients.sts, masker)
        if args.mode == "destroy":
            lines = destroy(run_clients, registry, masker, sleep)
        else:
            lines = plan_lines(*plan(run_clients, registry, masker))
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    for line in lines:
        stream.write(f"{line}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
