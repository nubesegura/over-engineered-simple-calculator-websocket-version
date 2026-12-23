"""Values of the Terraform path (dev only): checks them and hands them to the later steps through ``GITHUB_ENV``.

Every value is masked before it is written, so that no later step header or log line shows it. A deploy or a review
runs the same front checks as CloudFormation; a destroy needs only the buckets and the identity values.

Usage: ``python aws/scripts/tf_env.py --mode deploy|review-only|plan|destroy``.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO

import front_checks
from front_checks import Clients
from iac_common import ScriptError, load_registry
from mask import Masker

ENVIRONMENT = "dev"
DEPLOY_MODES = ("deploy", "review-only")
DESTROY_MODES = ("plan", "destroy")


def terraform_values(mode: str, *, environ: Mapping[str, str], clients: Clients, masker: Masker) -> dict[str, str]:
    """The variables that the units read and that are not already in the environment of the job."""
    values: dict[str, str] = {}
    if mode in DEPLOY_MODES:
        found = front_checks.run_front_checks(
            ENVIRONMENT, deploy=True, environ=environ, clients=clients, masker=masker, tool=front_checks.TERRAFORM
        )
        values = {
            "TG_ARTIFACT_BUCKET": found.artifacts_bucket,
            "TG_WS_CERTIFICATE_ARN": found.ws_certificate_arn,
            "TG_WS_DOMAIN_NAME": found.ws_domain_name,
            "TG_APIGW_LOGS_ROLE_ARN": found.api_gateway_cloudwatch_role_arn,
        }
    else:
        front_checks.check_iac_tool(environ, ENVIRONMENT, front_checks.TERRAFORM)
        front_checks.read_settings(environ, front_checks.REQUIRED_FOR_DEPLOY, masker)
        values["TG_ARTIFACT_BUCKET"] = front_checks.resolve_artifacts_bucket(clients.ssm, load_registry(), masker)
    values["TG_STATE_BUCKET"] = front_checks.resolve_state_bucket(clients.ssm, masker)
    return values


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    clients: Clients | None = None,
    out: TextIO | None = None,
) -> int:
    """Entry point. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Values of the Terraform path")
    parser.add_argument("--mode", required=True, choices=DEPLOY_MODES + DESTROY_MODES)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    masker = Masker(out=out, environ=environ)
    try:
        region = load_registry()["environments"][ENVIRONMENT]["region"]
        values = terraform_values(
            args.mode, environ=environ, clients=clients or front_checks.build_clients(region), masker=masker
        )
        target = environ.get("GITHUB_ENV")
        if not target:
            raise ScriptError("GITHUB_ENV is not set")
        with Path(target).open("a", encoding="utf-8", newline="\n") as handle:
            handle.writelines(f"{name}={value}\n" for name, value in values.items())
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    (out or sys.stdout).write("Terraform values ready\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
