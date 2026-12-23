"""Which tool owns dev (design point 7): stops a deploy or a destroy of one tool while the other holds resources.

CloudFormation owns dev while its root stack exists (any state but deleted). Without the root stack, any name of
``mustNotExist.dev`` means that Terraform owns dev, or that something was left behind. The state is not read.

Usage: ``python aws/scripts/ownership.py --action deploy|destroy`` with ``IAC_TOOL``, ``TARGET`` and ``MODE`` read
from the environment. Outside dev there is nothing to check.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from typing import Any, TextIO

import front_checks
import post_destroy_check
from cfn_deploy import stack_status
from iac_common import ScriptError, load_registry
from mask import Masker

ENVIRONMENT = "dev"
ACTIONS = ("deploy", "destroy")


def check_ownership(
    tool: str, action: str, mode: str, *, clients: post_destroy_check.CheckClients, registry: Mapping[str, Any]
) -> str:
    """Raise when the other tool owns dev; return a notice, or "" when there is nothing to say."""
    root = registry["environments"][ENVIRONMENT]["rootStack"]
    exists = stack_status(clients.cloudformation, root) is not None
    if tool == front_checks.TERRAFORM:
        if not exists:
            return ""
        if action == "deploy" and mode == "review-only":
            return "CloudFormation owns dev: this plan is for review only and a deployment would stop"
        raise ScriptError("CloudFormation owns dev: destroy it with IAC_TOOL unset first")
    if not exists:
        findings = post_destroy_check.Findings()
        post_destroy_check.check_names(clients, registry["mustNotExist"][ENVIRONMENT], findings)
        if findings.leftovers:
            raise ScriptError(f"Terraform owns dev, or something was left behind: {', '.join(findings.leftovers)}")
    return ""


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    clients: post_destroy_check.CheckClients | None = None,
    out: TextIO | None = None,
) -> int:
    """Entry point. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Which tool owns dev")
    parser.add_argument("--action", required=True, choices=ACTIONS)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    stream = sys.stdout if out is None else out
    masker = Masker(out=stream, environ=environ)
    registry = load_registry()
    try:
        if environ.get("TARGET", "").strip() != ENVIRONMENT:
            return 0
        tool = environ.get("IAC_TOOL", "").strip() or front_checks.CLOUDFORMATION
        front_checks.check_iac_tool(environ, ENVIRONMENT, tool if tool == front_checks.TERRAFORM else "cloudformation")
        run_clients = clients or post_destroy_check.build_clients(registry["environments"][ENVIRONMENT]["region"])
        notice = check_ownership(
            tool, args.action, environ.get("MODE", "").strip(), clients=run_clients, registry=registry
        )
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    except Exception as error:  # noqa: BLE001 - the message of an unexpected error can hold an identifier
        masker.annotate("error", f"unexpected {type(error).__name__} in the ownership check")
        return 1
    if notice:
        masker.annotate("notice", notice)
    stream.write("ownership check passed\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
