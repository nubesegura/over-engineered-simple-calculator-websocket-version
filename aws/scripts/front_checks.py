"""Front checks of the deploy and destroy runs; they stop the run before any change set.

Values come from ``env:`` only. Every identifier is masked before use; messages name a variable or a check, never a
value; no ``describe-certificate`` output is printed. The resolved values live in memory (``RuntimeValues``): a later
job reads them again instead of receiving them as an output.

Usage: ``python aws/scripts/front_checks.py --env dev|prod [--deploy]``. ``--deploy`` selects the deploy checks
(support address, identity variables, artifacts bucket, certificate, API Gateway account role); without it only the
account is verified.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, TextIO

from botocore.exceptions import BotoCoreError, ClientError

from iac_common import ENVIRONMENTS, ScriptError, aws_client, aws_error_code, load_registry
from mask import Masker

REQUIRED_ALWAYS = ("ROLE_ARN", "AWS_ACCOUNT_ID")
REQUIRED_FOR_DEPLOY = (
    "SUPPORT_EMAIL",
    "COGNITO_USER_POOL_ID",
    "COGNITO_APP_CLIENT_ID",
    "COGNITO_PUBLIC_APP_CLIENT_ID",
)
CLOUDFORMATION = "cloudformation"
HOST_PREFIX = "wss."
TERRAFORM = "terraform"
STATE_BUCKET_PARAMETER = "/addons/org/tfstate/bucket-name"


class FrontCheckError(ScriptError):
    """A front check failed; the message names the variable or the check only."""


@dataclass(frozen=True)
class Clients:
    """The four AWS clients the checks use (replaced by fakes in tests)."""

    sts: Any
    ssm: Any
    acm: Any
    apigateway: Any


@dataclass(frozen=True)
class RuntimeValues:
    """Values resolved at run time; empty when the check did not run. Never shown by ``repr``."""

    artifacts_bucket: str = field(default="", repr=False)
    ws_certificate_arn: str = field(default="", repr=False)
    ws_domain_name: str = field(default="", repr=False)
    api_gateway_cloudwatch_role_arn: str = field(default="", repr=False)
    cognito_user_pool_id: str = field(default="", repr=False)
    cognito_app_client_id: str = field(default="", repr=False)
    cognito_public_app_client_id: str = field(default="", repr=False)
    support_email: str = field(default="", repr=False)


def build_clients(region: str) -> Clients:
    """Real clients with bounded timeouts."""
    return Clients(
        sts=aws_client("sts", region),
        ssm=aws_client("ssm", region),
        acm=aws_client("acm", region),
        apigateway=aws_client("apigateway", region),
    )


def _aws_error(check: str, error: ClientError | BotoCoreError) -> FrontCheckError:
    return FrontCheckError(f"{check} failed ({aws_error_code(error)})")


def _read(environ: Mapping[str, str], name: str) -> str:
    return environ.get(name, "").strip()


def check_iac_tool(environ: Mapping[str, str], env: str = "", tool: str = CLOUDFORMATION) -> None:
    """``IAC_TOOL`` selects the caller's ``tool`` (unset means ``cloudformation``); ``terraform`` is for dev only.

    The value is never printed.
    """
    if (_read(environ, "IAC_TOOL") or CLOUDFORMATION) != tool or (tool == TERRAFORM and env != "dev"):
        raise FrontCheckError(f"IAC_TOOL must be '{tool}'" + (", in dev only" if tool == TERRAFORM else ""))


def read_settings(environ: Mapping[str, str], names: Sequence[str], masker: Masker) -> dict[str, str]:
    """Read the required variables, mask them, and name every empty one (names only)."""
    values = {name: _read(environ, name) for name in names}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise FrontCheckError(f"required variables are empty or not set: {', '.join(missing)}")
    for value in values.values():
        masker.mask(value)
    return values


def check_client_ids(web: str, public: str) -> None:
    """A copy-paste error would silently drop one of the two accepted clients."""
    if web == public:
        raise FrontCheckError("COGNITO_APP_CLIENT_ID and COGNITO_PUBLIC_APP_CLIENT_ID must differ")


def check_account(sts: Any, expected: str, masker: Masker) -> None:
    """The credentials point to the expected account; neither id is printed."""
    try:
        actual = sts.get_caller_identity()["Account"]
    except (ClientError, BotoCoreError) as error:
        raise _aws_error("account check", error) from None
    masker.mask(actual)
    if actual != expected:
        raise FrontCheckError("the credentials do not point to the expected AWS account")


def _ssm_value(ssm: Any, name: str, check: str) -> str:
    try:
        value = str(ssm.get_parameter(Name=name)["Parameter"]["Value"]).strip()
    except (ClientError, BotoCoreError) as error:
        raise _aws_error(check, error) from None
    if not value:
        raise FrontCheckError(f"{check} failed (empty value)")
    return value


def resolve_artifacts_bucket(ssm: Any, registry: Mapping[str, Any], masker: Masker) -> str:
    """The shared SAM artifacts bucket name, masked as soon as it is read."""
    bucket = _ssm_value(ssm, registry["artifactsBucketParameter"], "artifacts bucket lookup")
    masker.mask(bucket)
    return bucket


def resolve_state_bucket(ssm: Any, masker: Masker) -> str:
    """The Terraform state bucket of the account baseline, masked as soon as it is read."""
    bucket = _ssm_value(ssm, STATE_BUCKET_PARAMETER, "state bucket lookup")
    masker.mask(bucket)
    return bucket


def resolve_certificate(clients: Clients, parameter: str, masker: Masker) -> tuple[str, str]:
    """Certificate ARN and host of the shared certificate: ``ISSUED``, host ``wss.*``, no wildcard."""
    arn = _ssm_value(clients.ssm, parameter, "certificate parameter lookup")
    masker.mask(arn)
    try:
        certificate = clients.acm.describe_certificate(CertificateArn=arn)["Certificate"]
    except (ClientError, BotoCoreError) as error:
        raise _aws_error("certificate lookup", error) from None
    if certificate.get("Status") != "ISSUED":
        raise FrontCheckError("the certificate is not ISSUED")
    host = str(certificate.get("DomainName", ""))
    masker.mask(host)
    if not host.startswith(HOST_PREFIX) or len(host) == len(HOST_PREFIX) or "*" in host:
        raise FrontCheckError("the certificate host must start with 'wss.' and have no wildcard")
    return arn, host


def resolve_cloudwatch_role(apigateway: Any, masker: Masker) -> str:
    """The account-level API Gateway logging role; a deploy needs it because stage logging is unconditional."""
    try:
        role = str(apigateway.get_account().get("cloudwatchRoleArn", ""))
    except (ClientError, BotoCoreError) as error:
        raise _aws_error("API Gateway account lookup", error) from None
    masker.mask(role)
    if not role:
        raise FrontCheckError(
            "the account has no API Gateway CloudWatch logging role; ask the account baseline owner to set it"
        )
    return role


def run_front_checks(
    env: str,
    *,
    deploy: bool,
    environ: Mapping[str, str],
    clients: Clients,
    masker: Masker,
    tool: str = CLOUDFORMATION,
) -> RuntimeValues:
    """Run the checks in order; return the resolved values (empty for the checks a destroy skips)."""
    check_iac_tool(environ, env, tool)
    required = REQUIRED_ALWAYS + (REQUIRED_FOR_DEPLOY if deploy else ())
    settings = read_settings(environ, required, masker)
    if deploy:
        check_client_ids(settings["COGNITO_APP_CLIENT_ID"], settings["COGNITO_PUBLIC_APP_CLIENT_ID"])
    check_account(clients.sts, settings["AWS_ACCOUNT_ID"], masker)
    if not deploy:
        return RuntimeValues()
    registry = load_registry()
    bucket = resolve_artifacts_bucket(clients.ssm, registry, masker)
    parameter = registry["wsCertificateParameter"][env]
    arn, host = resolve_certificate(clients, parameter, masker) if parameter else ("", "")
    return RuntimeValues(
        artifacts_bucket=bucket,
        ws_certificate_arn=arn,
        ws_domain_name=host,
        api_gateway_cloudwatch_role_arn=resolve_cloudwatch_role(clients.apigateway, masker),
        cognito_user_pool_id=settings["COGNITO_USER_POOL_ID"],
        cognito_app_client_id=settings["COGNITO_APP_CLIENT_ID"],
        cognito_public_app_client_id=settings["COGNITO_PUBLIC_APP_CLIENT_ID"],
        support_email=settings["SUPPORT_EMAIL"],
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    clients: Clients | None = None,
    out: TextIO | None = None,
) -> int:
    """Entry point of the ``front-checks`` action. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Front checks of the deploy and destroy runs")
    parser.add_argument("--env", required=True, choices=ENVIRONMENTS)
    parser.add_argument("--deploy", action="store_true", help="also run the deploy checks")
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    masker = Masker(out=out, environ=environ)
    registry = load_registry()
    try:
        run_clients = clients or build_clients(registry["environments"][args.env]["region"])
        values = run_front_checks(args.env, deploy=args.deploy, environ=environ, clients=run_clients, masker=masker)
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    if args.deploy:
        masker.write_summary(f"custom domain: {'set' if values.ws_domain_name else 'not used'}")
    (out or sys.stdout).write("front checks passed\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
