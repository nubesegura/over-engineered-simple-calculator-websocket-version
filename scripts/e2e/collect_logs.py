"""Collect the CloudWatch logs and the alarm state of an end-to-end run of the calc CLI. READ ONLY.

Usage:
    python scripts/e2e/collect_logs.py --run-dir <run folder> [--env dev|prod] [--profile tf-local-admin-<env>]
        [--region us-east-2]
        [--wait 60]

Reads results.json of the run folder (start and end times, txIds), waits --wait seconds for log ingestion, then reads:
    /aws/lambda/fnc-useast2-oecalc-ws-calculate-<env>   (filter-log-events in the run window, with one minute of margin)
    /aws/appsync/apis/<api id of gql-useast2-oecalc-ws-<env>>
    /aws/lambda/fnc-useast2-oecalc-ws-handler-<env>, ...-authorizer-<env>, ...-ops-publisher-<env> (WebSocket sessions
        and the live operations publisher) and /aws/apigateway/apig-useast2-oecalc-ws-<env> (API Gateway access logs)
    alarm alrm-useast2-oecalc-ws-calculate-errors-<env> (state and last reason)
and writes into <run folder>/logs/:
    lambda-calculate.jsonl, appsync.jsonl, lambda-ws-handler.jsonl, lambda-ws-authorizer.jsonl,
    lambda-ops-publisher.jsonl, apigateway-ws-access.jsonl   one event per line (timestamp, stream, message), sanitized
    summary.json                            counts, ERROR lines, txIds found in the Lambda logs, alarm state, checks

Consoles: every console-*/results.json is merged (console-1, console-2, console-ops). TxIds of consoles run with
--mode session are looked for in the ws-handler log group, the others in the calculate function's log group.

Sanitizing: 12-digit numbers become ************, JWTs become <jwt>, the test-user passwords (from the secrets file)
become <password>. If a password or a JWT was found in the raw logs (API Gateway access logs included: the ID token must never be
there), the check "no secrets in logs" fails: that is a
finding to report, not something to hide.

Exit codes: 0 every check passed, 1 a check failed, 2 usage or AWS error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_env

WS_HANDLER_FILE = "lambda-ws-handler.jsonl"
ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
JWT = re.compile(r"eyJ[\w-]{10,}\.[\w-]+\.[\w-]*")
MARGIN = timedelta(minutes=1)


def extra_log_groups(env: str) -> dict[str, str]:
    """Output file name -> log group of the WebSocket and publisher components of the environment."""
    return {
        "lambda-ws-handler.jsonl": e2e_env.lambda_log_group("handler", env),
        "lambda-ws-authorizer.jsonl": e2e_env.lambda_log_group("authorizer", env),
        "lambda-ops-publisher.jsonl": e2e_env.lambda_log_group("ops-publisher", env),
        "apigateway-ws-access.jsonl": f"/aws/apigateway/apig-{e2e_env.PREFIX}-{env}",
    }


def parse_time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def sanitize(message: str, passwords: list[str]) -> tuple[str, list[str]]:
    """Masked copy of the message and the kinds of secret that were found in it."""
    found: list[str] = []
    for password in passwords:
        if password and password in message:
            message = message.replace(password, "<password>")
            found.append("password")
    if JWT.search(message):
        found.append("jwt")
        message = JWT.sub("<jwt>", message)
    return ACCOUNT_ID.sub("************", message), found


def read_events(logs: Any, group: str, start: datetime, end: datetime) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {
        "logGroupName": group,
        "startTime": int(start.timestamp() * 1000),
        "endTime": int(end.timestamp() * 1000),
    }
    while True:
        page = logs.filter_log_events(**kwargs)
        events.extend(page.get("events", []))
        token = page.get("nextToken")
        if not token or token == kwargs.get("nextToken"):
            return events
        kwargs["nextToken"] = token


def write_jsonl(
    path: Path, events: list[dict[str, Any]], passwords: list[str]
) -> tuple[list[str], list[str]]:
    """Write the sanitized events; return the messages and the secret kinds found."""
    lines, messages, found = [], [], []
    for event in events:
        message, kinds = sanitize(event.get("message", "").rstrip(), passwords)
        found.extend(kinds)
        messages.append(message)
        stamp = datetime.fromtimestamp(event["timestamp"] / 1000, UTC).isoformat(
            timespec="milliseconds"
        )
        lines.append(
            json.dumps(
                {"timestamp": stamp, "stream": event.get("logStreamName", ""), "message": message}
            )
        )
    path.write_bytes(("\n".join(lines) + ("\n" if lines else "")).encode("utf-8"))
    return messages, found


def error_lines(messages: list[str]) -> list[str]:
    """Lines at ERROR level (JSON logs of Powertools, Lambda platform errors, AppSync errors)."""
    hits = []
    for message in messages:
        compact = message.replace(" ", "")
        # Powertools writes "level"; the Lambda runtime writes "log_level" for an exception that escapes the handler.
        if (
            '"level":"ERROR"' in compact
            or '"log_level":"ERROR"' in compact
            or message.startswith(("[ERROR]", "ERROR"))
        ):
            hits.append(message[:500])
    return hits


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Collect CloudWatch logs of an e2e run (read only)."
    )
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument(
        "--env",
        choices=e2e_env.ENVIRONMENTS,
        default=e2e_env.default_env(),
        help="deployment to read (default: E2E_ENV or dev)",
    )
    parser.add_argument(
        "--profile", default=None, help="AWS profile (default: tf-local-admin-<env>)"
    )
    parser.add_argument("--region", default=e2e_env.REGION)
    parser.add_argument(
        "--secrets-file", type=Path, default=None, help="default: .secrets/test-users-<env>.json"
    )
    parser.add_argument("--wait", type=int, default=60, help="seconds to wait for log ingestion")
    args = parser.parse_args(argv)
    profile = args.profile or e2e_env.profile_name(args.env)
    secrets_file = args.secrets_file or e2e_env.secrets_file(args.env)
    function_log_group = e2e_env.lambda_log_group("calculate", args.env)
    api_name = e2e_env.graphql_api_name(args.env)
    alarm_name = e2e_env.resource("alrm", "calculate-errors", args.env)
    extra_groups = extra_log_groups(args.env)
    # Parallel mode writes one results.json per console (console-1/, console-2/): merge their windows and txIds.
    files = sorted(args.run_dir.glob("console-*/results.json")) or [args.run_dir / "results.json"]
    try:
        parts = [(path.parent.name, json.loads(path.read_text(encoding="utf-8"))) for path in files]
    except (OSError, ValueError):
        print(f"no results.json in {args.run_dir}; run cli_driver.py first", file=sys.stderr)
        return 2
    results = {
        "started_at": min(part["started_at"] for _, part in parts),
        "ended_at": max(part["ended_at"] for _, part in parts),
        "tx_ids": {
            (f"{name}/{key}" if len(parts) > 1 else key): value
            for name, part in parts
            for key, value in part.get("tx_ids", {}).items()
        },
        "session_tx_ids": {
            f"{name}/{key}": value
            for name, part in parts
            if part.get("mode") == "session"
            for key, value in part.get("tx_ids", {}).items()
        },
    }
    try:
        passwords = [str(v) for v in json.loads(secrets_file.read_text(encoding="utf-8")).values()]
    except (OSError, ValueError):
        passwords = []
    start = parse_time(results["started_at"]) - MARGIN
    end = parse_time(results["ended_at"]) + MARGIN
    time.sleep(max(args.wait, 0))
    session = boto3.Session(profile_name=profile, region_name=args.region)
    logs = session.client("logs")
    try:
        apis = session.client("appsync").list_graphql_apis()["graphqlApis"]
        api_id = next(api["apiId"] for api in apis if api["name"] == api_name)
        alarm = session.client("cloudwatch").describe_alarms(AlarmNames=[alarm_name])[
            "MetricAlarms"
        ]
        lambda_events = read_events(logs, function_log_group, start, end)
        appsync_events = read_events(logs, f"/aws/appsync/apis/{api_id}", start, end)
        extra_events = {
            name: read_events(logs, group, start, end) for name, group in extra_groups.items()
        }
    except StopIteration:
        print(f"the GraphQL API {api_name} was not found in {args.region}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - report any AWS error and stop
        print(f"AWS error: {ACCOUNT_ID.sub('************', str(error))[:400]}", file=sys.stderr)
        return 2
    out = args.run_dir / "logs"
    out.mkdir(parents=True, exist_ok=True)
    lambda_messages, found_lambda = write_jsonl(
        out / "lambda-calculate.jsonl", lambda_events, passwords
    )
    appsync_messages, found_appsync = write_jsonl(out / "appsync.jsonl", appsync_events, passwords)
    extra_messages: dict[str, list[str]] = {}
    found_extra: list[str] = []
    for name, events in extra_events.items():
        extra_messages[name], found = write_jsonl(out / name, events, passwords)
        found_extra.extend(found)
    joined = "\n".join(lambda_messages)
    joined_ws = "\n".join(extra_messages[WS_HANDLER_FILE])
    session_ids = results["session_tx_ids"]
    tx_seen = {
        name: tx in (joined_ws if name in session_ids else joined)
        for name, tx in results.get("tx_ids", {}).items()
    }
    lambda_errors = error_lines(lambda_messages)
    alarm_state = alarm[0]["StateValue"] if alarm else "NOT_FOUND"
    checks = {
        "lambda logs present": len(lambda_events) > 0
        or bool(extra_events["lambda-ws-handler.jsonl"]),
        "no secrets in logs": not (found_lambda or found_appsync or found_extra),
        "ws-handler logs present when sessions ran": bool(extra_events["lambda-ws-handler.jsonl"])
        or not session_ids,
        "every server-side txId appears in the Lambda logs": all(tx_seen.values())
        if tx_seen
        else False,
        "alarm exists": alarm_state != "NOT_FOUND",
    }
    summary = {
        "window": {"start": start.isoformat(), "end": end.isoformat()},
        "lambda": {"events": len(lambda_events), "error_lines": lambda_errors},
        "appsync": {
            "events": len(appsync_events),
            "error_lines": error_lines(appsync_messages)[:20],
        },
        "websocket_and_publisher": {
            name: {"events": len(events), "error_lines": error_lines(extra_messages[name])[:20]}
            for name, events in extra_events.items()
        },
        "tx_ids_in_lambda_logs": tx_seen,
        "secrets_found": sorted(set(found_lambda + found_appsync + found_extra)),
        "alarm": {
            "name": alarm_name,
            "state": alarm_state,
            "reason": ACCOUNT_ID.sub("************", alarm[0].get("StateReason", ""))
            if alarm
            else "",
        },
        "checks": checks,
        "passed": all(checks.values()),
        "note": "The function logs DIVIDE_BY_ZERO at INFO (it is stored, not raised) and the idempotency conflict at "
        "WARNING; any Lambda ERROR line is a finding. AppSync logs the raised IDEMPOTENCY_CONFLICT at ERROR by design.",
    }
    (out / "summary.json").write_bytes(json.dumps(summary, indent=2).encode("utf-8"))
    print(json.dumps({k: summary[k] for k in ("checks", "passed", "secrets_found")}, indent=2))
    extra_counts = ", ".join(
        f"{name.split('.')[0]} {len(events)}" for name, events in extra_events.items()
    )
    print(
        f"lambda events {len(lambda_events)}, appsync events {len(appsync_events)}, {extra_counts}, alarm {alarm_state}"
    )
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
