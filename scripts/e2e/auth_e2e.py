"""Authenticated end-to-end driver of the WebSocket baseline (dev only; requirement 17.3).

It reads the stack outputs, creates a temporary user in the shared pool (random password, made permanent with
`admin-set-user-password`), signs in with the public client and checks, with that user's tokens:

1. one calculation over GraphQL, `history`, and an idempotent repeat;
2. one calculation over WebSocket and an idempotent repeat;
3. the ACCESS token refused by both APIs (N5);
4. the `/ops/operations` subscription refused while the user is not an operator (N8);
5. evidence from the ops-publisher logs (lines present, no ERROR level);
6. when the operators group exists: the user joins it and receives the event of a WebSocket calculation;
7. a synthetic alarm state change that returns to OK (skipped with `--skip-alarm`);
8. WebSocket access log lines for connect, message and disconnect, or a RECORD line when none arrive (8.4).

The user is deleted in a `finally`. Output holds no token, password, user name or identifier: every line passes
through the masker and failures are described by exception type and AWS error code only. Configuration comes from
options, `E2E_*` variables and an optional local `scripts/e2e/.env` (see `.env.example`; never versioned).

Usage: python scripts/e2e/auth_e2e.py [--env dev] [--profile NAME] [--stack NAME] [--ops-group NAME] [--skip-alarm]
Exit codes: 0 no check failed, 1 a check failed, 2 usage or refusal.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_env
from auth_e2e_aws import (
    MissingOutputs,
    TemporaryUser,
    Tokens,
    read_outputs,
    read_outputs_file,
)
from auth_e2e_checks import (
    Context,
    check_access_logs,
    check_access_token_refused,
    check_alarm,
    check_graphql,
    check_ops_denied,
    check_ops_receives,
    check_publisher_logs,
    check_websocket,
)
from auth_e2e_config import CLIENTS, DEFAULT_OPS_GROUP, ENV_FILE, load_env_file
from auth_e2e_net import Connector, GraphQlPost, https_post, websockets_connector
from e2e_redact import FAIL, PASS, SKIP, Masker, Report, describe_error

CLOCK_SKEW_MS = 30_000


def run_checks(ctx: Context, report: Report, user: TemporaryUser, skip_alarm: bool) -> None:
    started_ms = int(ctx.clock() * 1000) - CLOCK_SKEW_MS
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_ms / 1000))
    holder: list[Tokens] = []

    def sign_in() -> None:
        user.create()
        holder.append(user.sign_in(ctx.outputs.client_id, ctx.masker))

    report.guard("temporary user and sign-in", sign_in)
    if holder:
        report.add(PASS, "temporary user and sign-in")
        tokens = holder[0]
        report.guard("GraphQL", lambda: check_graphql(ctx, report, tokens, since))
        report.guard("WebSocket", lambda: check_websocket(ctx, report, tokens))
        report.guard("N5", lambda: check_access_token_refused(ctx, report, tokens))
        report.guard("N8", lambda: check_ops_denied(ctx, report, tokens))
        report.guard(
            "ops events", lambda: check_ops_receives(ctx, report, user, ctx.outputs.client_id)
        )
        report.guard("ops-publisher logs", lambda: check_publisher_logs(ctx, report, started_ms))
        report.guard("access logs", lambda: check_access_logs(ctx, report, started_ms))
    if skip_alarm:
        report.add(SKIP, "synthetic alarm state change", "--skip-alarm")
    else:
        report.guard("synthetic alarm", lambda: check_alarm(ctx, report))


def run(ctx: Context, report: Report, skip_alarm: bool) -> None:
    user = TemporaryUser(ctx.clients["cognito"], ctx.outputs.user_pool_id, ctx.masker)
    try:
        run_checks(ctx, report, user, skip_alarm)
    finally:
        failure = user.delete()
        if failure is None:
            report.add(PASS, "temporary user deleted")
        else:
            report.add(
                FAIL, "temporary user deleted", f"cleanup failed: {failure}; delete it by hand"
            )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--env", default=e2e_env.default_env(), help="dev only; prod is refused")
    parser.add_argument("--profile", default=os.environ.get("E2E_AWS_PROFILE"))
    parser.add_argument("--stack", default=os.environ.get("E2E_STACK_NAME"))
    parser.add_argument(
        "--outputs-file",
        type=Path,
        help="outputs of the Terraform path, read instead of the stack",
    )
    parser.add_argument("--ops-group", default=os.environ.get("E2E_OPS_GROUP", DEFAULT_OPS_GROUP))
    parser.add_argument("--alarm-name", default=os.environ.get("E2E_ALARM_NAME"))
    parser.add_argument(
        "--skip-alarm", action="store_true", help="do not change the state of the alarm"
    )
    return parser.parse_args(argv)


def make_session(profile: str) -> Any:
    import boto3

    return boto3.Session(profile_name=profile, region_name=e2e_env.REGION)


def main(
    argv: list[str] | None = None,
    *,
    session: Any = None,
    connector: Connector | None = None,
    post: GraphQlPost | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.time,
    env_file: Path | None = ENV_FILE,
    write: Callable[[str], None] = print,
) -> int:
    if env_file is not None:
        load_env_file(env_file, os.environ)
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.env != "dev":
        write("refused: this driver runs against dev only")
        return 2
    masker = Masker()
    report = Report(masker, write)
    session = session or make_session(args.profile or e2e_env.profile_name(args.env))
    try:
        if args.outputs_file:
            outputs = read_outputs_file(args.outputs_file)
        else:
            outputs = read_outputs(
                session.client("cloudformation"), args.stack or e2e_env.stack_name(args.env)
            )
    except Exception as error:  # noqa: BLE001 - reported by type and AWS code only
        report.add(FAIL, "stack outputs", describe_error(error) + _missing_names(error))
        return 1
    ctx = Context(
        outputs=outputs,
        env=args.env,
        clients={name: session.client(service) for name, service in CLIENTS.items()},
        connector=connector or websockets_connector,
        post=post or https_post,
        sleep=sleep,
        clock=clock,
        masker=masker,
        ops_group=args.ops_group,
        alarm_name=args.alarm_name or e2e_env.resource("alrm", "calculate-errors", args.env),
    )
    run(ctx, report, args.skip_alarm)
    return 1 if report.failed else 0


def _missing_names(error: Exception) -> str:
    return f" - {error}" if isinstance(error, MissingOutputs) else ""


if __name__ == "__main__":
    sys.exit(main())
