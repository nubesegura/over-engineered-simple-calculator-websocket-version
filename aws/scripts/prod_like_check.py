"""Prod-like check of N7 on a dev stack (design.md section 4, O14): 401 before the authorizer.

A dev stack deployed with ``AcceptQueryToken=false`` has the prod identity source
(``route.request.header.Sec-WebSocket-Protocol``). An anonymous upgrade without that header must be refused with 401
by API Gateway itself, and the access log must show the record with ``routeKey`` ``$connect``, ``status`` 401 and an
empty ``authorizeStatus`` (the authorizer never ran). Run it before every prod build while O14 is open.

It never runs against prod: any ``ENVIRONMENT_TYPE`` other than ``dev`` is refused before a client or a socket exists.
The network sits behind two injectable parts (the upgrade probe of ``smoke_test`` and an access log reader), so the
tests are offline. Identifiers are masked before use and never printed.

Usage: ``python aws/scripts/prod_like_check.py`` with ``WEBSOCKET_URL``, ``ACCESS_LOG_GROUP``, ``ENVIRONMENT_TYPE``,
``ACCEPT_QUERY_TOKEN`` and ``AWS_REGION`` in the environment (the stack outputs and parameters of the dev deploy).
"""

from __future__ import annotations

import argparse
import math
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from botocore.exceptions import BotoCoreError, ClientError

from iac_common import ScriptError, aws_client, aws_error_code
from mask import Masker
from smoke_test import SCHEME, TransportError, UpgradeResponse, upgrade_response

ALLOWED_ENVIRONMENT = "dev"
CONNECT_ROUTE = "$connect"
REFUSED_STATUS = 401
# The window starts this long before the local clock read, so a clock skew cannot hide the record of the probe.
CLOCK_MARGIN_SECONDS = 5.0
EMPTY_VALUES = frozenset({"", "-"})
DEFAULT_TRIES = 12
DEFAULT_INTERVAL_SECONDS = 10.0
QUERY_POLLS = 30
QUERY_POLL_SECONDS = 1.0
QUERY_LIMIT = 50
QUERY = (
    "fields requestId, routeKey, status, authorizeStatus"
    f' | filter routeKey = "{CONNECT_ROUTE}"'
    f" | sort @timestamp desc | limit {QUERY_LIMIT}"
)
REQUIRED_VARIABLES = ("WEBSOCKET_URL", "ACCESS_LOG_GROUP", "ENVIRONMENT_TYPE", "ACCEPT_QUERY_TOKEN", "AWS_REGION")

Probe = Callable[[str], UpgradeResponse]
Clock = Callable[[], float]
Sleep = Callable[[float], None]
Record = Mapping[str, str]


class ProdLikeCheckError(ScriptError):
    """The check failed or was refused; the message never carries the URL, a log group or an account value."""


class AccessLogReader(Protocol):
    """Reads the `$connect` records of the access log in a time window (seconds since the epoch)."""

    def connect_records(self, log_group: str, since: float, until: float) -> list[Record]: ...


def parse_records(rows: Sequence[Sequence[Mapping[str, str]]]) -> list[Record]:
    """Turn Logs Insights result rows into plain records (the ``@ptr`` helper field is dropped)."""
    return [{cell["field"]: cell["value"] for cell in row if not cell["field"].startswith("@")} for row in rows]


class InsightsReader:
    """Access log reader over CloudWatch Logs Insights; ``logs`` is a boto3 ``logs`` client (or a fake)."""

    def __init__(self, logs: Any, *, sleep: Sleep = time.sleep) -> None:
        self._logs = logs
        self._sleep = sleep

    def connect_records(self, log_group: str, since: float, until: float) -> list[Record]:
        """Run the bounded query and return the `$connect` records of the window."""
        try:
            query_id = self._logs.start_query(
                logGroupName=log_group,
                startTime=math.floor(since),
                endTime=math.ceil(until),
                queryString=QUERY,
            )["queryId"]
            for _ in range(QUERY_POLLS):
                answer = self._logs.get_query_results(queryId=query_id)
                status = answer["status"]
                if status == "Complete":
                    return parse_records(answer["results"])
                if status != "Running" and status != "Scheduled":
                    raise ProdLikeCheckError(f"the access log query ended as {status}")
                self._sleep(QUERY_POLL_SECONDS)
        except (ClientError, BotoCoreError) as error:
            raise ProdLikeCheckError(f"the access log query failed ({aws_error_code(error)})") from None
        raise ProdLikeCheckError("the access log query did not complete in time")


def _validate(url: str, log_group: str, environment: str, accept_query: str, tries: int) -> None:
    if environment != ALLOWED_ENVIRONMENT:
        raise ProdLikeCheckError("refused: this check runs against a dev stack only, never prod")
    if accept_query != "false":
        raise ProdLikeCheckError("the stack is not prod-like: AcceptQueryToken must be false")
    if not url.startswith(SCHEME):
        raise ProdLikeCheckError("the WebSocket URL must start with wss://")
    if not log_group:
        raise ProdLikeCheckError("the access log group is empty")
    if tries < 1:
        raise ProdLikeCheckError("tries must be at least 1")


def _is_refusal(record: Record) -> bool:
    return record.get("routeKey") == CONNECT_ROUTE and record.get("status") == str(REFUSED_STATUS)


def _authorizer_ran(record: Record) -> bool:
    return _is_refusal(record) and record.get("authorizeStatus", "") not in EMPTY_VALUES


def _is_pre_authorizer_refusal(record: Record) -> bool:
    return _is_refusal(record) and record.get("authorizeStatus", "") in EMPTY_VALUES


def _own_records(records: Sequence[Record], request_id: str | None) -> list[Record]:
    """Keep the records of the probe when its request id is known and the log carries one; else all of them."""
    if request_id is None or not any("requestId" in record for record in records):
        return list(records)
    return [record for record in records if record.get("requestId") == request_id]


def run_check(
    url: str,
    log_group: str,
    *,
    environment: str,
    accept_query: str,
    probe: Probe = upgrade_response,
    reader: AccessLogReader,
    clock: Clock = time.time,
    sleep: Sleep = time.sleep,
    tries: int = DEFAULT_TRIES,
    interval: float = DEFAULT_INTERVAL_SECONDS,
) -> int:
    """Return the poll attempt that found the access log record; raise ProdLikeCheckError otherwise."""
    _validate(url, log_group, environment, accept_query, tries)
    started = clock() - CLOCK_MARGIN_SECONDS
    try:
        answer = probe(url)
    except TransportError as exc:
        raise ProdLikeCheckError(f"the anonymous upgrade did not complete ({exc})") from None
    if answer.status != REFUSED_STATUS:
        raise ProdLikeCheckError(f"the anonymous upgrade answered {answer.status}, expected {REFUSED_STATUS}")
    for attempt in range(1, tries + 1):
        records = _own_records(reader.connect_records(log_group, started, clock()), answer.request_id)
        # Only a 401 with a filled authorizeStatus proves the authorizer ran for the probe; the other records of
        # the window (a developer connecting at the same time) say nothing about it.
        if any(_authorizer_ran(record) for record in records):
            raise ProdLikeCheckError("the authorizer ran for the anonymous upgrade (authorizeStatus is not empty)")
        if any(_is_pre_authorizer_refusal(record) for record in records):
            return attempt
        if attempt < tries:
            sleep(interval)
    raise ProdLikeCheckError(
        f"no access log record with routeKey {CONNECT_ROUTE}, status {REFUSED_STATUS} and empty authorizeStatus "
        "after the polls (whether API Gateway logs these refusals is DT-SP fact 3)"
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    probe: Probe = upgrade_response,
    reader: AccessLogReader | None = None,
) -> int:
    """Entry point. Returns the exit code: 0 passed, 1 failed or refused."""
    parser = argparse.ArgumentParser(description="Prod-like N7 check on a dev stack")
    parser.add_argument("--tries", type=int, default=DEFAULT_TRIES)
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_SECONDS)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    masker = Masker(environ=environ)
    values = {name: environ.get(name, "").strip() for name in REQUIRED_VARIABLES}
    try:
        missing = [name for name, value in values.items() if not value]
        if missing:
            raise ProdLikeCheckError(f"{', '.join(missing)} empty or not set")
        masker.mask(values["WEBSOCKET_URL"])
        masker.mask(values["ACCESS_LOG_GROUP"])
        _validate(
            values["WEBSOCKET_URL"],
            values["ACCESS_LOG_GROUP"],
            values["ENVIRONMENT_TYPE"],
            values["ACCEPT_QUERY_TOKEN"],
            args.tries,
        )
        reader = reader or InsightsReader(aws_client("logs", values["AWS_REGION"]))
        attempt = run_check(
            values["WEBSOCKET_URL"],
            values["ACCESS_LOG_GROUP"],
            environment=values["ENVIRONMENT_TYPE"],
            accept_query=values["ACCEPT_QUERY_TOKEN"],
            probe=probe,
            reader=reader,
            tries=args.tries,
            interval=args.interval,
        )
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    sys.stdout.write(f"prod-like N7 check passed (poll {attempt}): 401 before the authorizer, authorizeStatus empty\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
