"""Environment-dependent names shared by the end-to-end drivers (dev and prod deployments).

The environment comes from --env or from the E2E_ENV variable and defaults to dev. Every derived value
(stack, AWS profile, secrets file, resource names) can still be overridden with the explicit options of the drivers.
"""

from __future__ import annotations

import os
from pathlib import Path

ENVIRONMENTS = ("dev", "prod")
DEFAULT_ENV = "dev"
REGION = "us-east-2"
PREFIX = "useast2-oecalc-ws"


def default_env() -> str:
    """Environment named by E2E_ENV, or dev; an unknown value is rejected."""
    value = os.environ.get("E2E_ENV", DEFAULT_ENV)
    if value not in ENVIRONMENTS:
        raise SystemExit(f"E2E_ENV must be one of {', '.join(ENVIRONMENTS)}, not {value!r}")
    return value


def stack_name(env: str) -> str:
    return f"stk-{PREFIX}-{env}"


def profile_name(env: str) -> str:
    return f"tf-local-admin-{env}"


def secrets_file(env: str) -> Path:
    return Path(f".secrets/test-users-{env}.json")


def resource(acronym: str, name: str, env: str) -> str:
    """Resource name `<acronym>-useast2-oecalc-ws-<name>-<env>`."""
    return f"{acronym}-{PREFIX}-{name}-{env}"


def graphql_api_name(env: str) -> str:
    return f"gql-{PREFIX}-{env}"


def lambda_log_group(name: str, env: str) -> str:
    return f"/aws/lambda/{resource('fnc', name, env)}"
