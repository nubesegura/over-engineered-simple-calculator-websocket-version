"""Checks of the authenticated e2e driver: GraphQL, WebSocket, N5, N8, Events, logs and the alarm.

Every check takes the injected `Context` and a `Report`, so tests drive them with fakes.
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import e2e_env
from auth_e2e_aws import (
    Outputs,
    TemporaryUser,
    Tokens,
    alarm_state,
    group_exists,
    log_messages,
    poll,
)
from auth_e2e_net import Connector, GraphQlPost, Refused, Socket
from e2e_redact import FAIL, PASS, RECORD, SKIP, Masker, Report

REFUSED_STATUSES = (401, 403)
# AppSync error types for a caller that is authenticated but not allowed (a malformed request gives other types).
UNAUTHORIZED_TYPES = ("UnauthorizedException", "Unauthorized", "UNAUTHORIZED")
EVENTS_SUBPROTOCOL = "aws-appsync-event-ws"
# Offered on every `$connect`: without it the prod API answers 401 before the authorizer runs.
WS_SUBPROTOCOL = "oecalc.v1"
OPS_CHANNEL = "/ops/operations"
RECV_SECONDS = 3.0
HANDSHAKE_READS = 10
EVENT_READS = 10
LOG_ATTEMPTS = 12
LOG_DELAY_SECONDS = 5.0
ACCESS_EVENT_TYPES = ("CONNECT", "MESSAGE", "DISCONNECT")

CALCULATE_MUTATION = (
    "mutation Calculate($input: CalculateInput!) { calculate(input: $input) "
    "{ txId a b op result status errorCode source createdAt } }"
)
HISTORY_QUERY = (
    "query History($limit: Int, $since: AWSDateTime) { history(limit: $limit, since: $since) "
    "{ items { txId result status } nextToken } }"
)


@dataclass
class Context:
    """Everything the checks need; the transports and the clock are injected so tests use fakes."""

    outputs: Outputs
    env: str
    clients: dict[str, Any]
    connector: Connector
    post: GraphQlPost
    sleep: Callable[[float], None]
    clock: Callable[[], float]
    masker: Masker
    ops_group: str
    alarm_name: str


class SubscriptionRefused(Exception):
    """The Events API did not accept the subscription; `kind` is a plain error type name or `http`."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


# --- GraphQL ---------------------------------------------------------------------------------------------


def graphql(
    ctx: Context, token: str, query: str, variables: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    headers = {"Authorization": token, "Content-Type": "application/json"}
    return ctx.post(ctx.outputs.graphql_url, headers, {"query": query, "variables": variables})


def calculate_variables(tx_id: str) -> dict[str, Any]:
    return {"input": {"txId": tx_id, "a": 6, "b": 7, "op": "MULTIPLY"}}


def graphql_calculation(body: dict[str, Any]) -> dict[str, Any] | None:
    data = body.get("data")
    calculation = data.get("calculate") if isinstance(data, dict) else None
    return calculation if isinstance(calculation, dict) else None


def graphql_history_ids(body: dict[str, Any]) -> list[str] | None:
    data = body.get("data")
    page = data.get("history") if isinstance(data, dict) else None
    items = page.get("items") if isinstance(page, dict) else None
    return (
        [str(item.get("txId")) for item in items if isinstance(item, dict)]
        if isinstance(items, list)
        else None
    )


def is_expected_result(calculation: dict[str, Any] | None) -> bool:
    return (
        calculation is not None
        and calculation.get("status") == "OK"
        and calculation.get("result") == 42
    )


def check_graphql(ctx: Context, report: Report, tokens: Tokens, since: str) -> None:
    tx_id = str(uuid.uuid4())
    _, first_body = graphql(ctx, tokens.id_token, CALCULATE_MUTATION, calculate_variables(tx_id))
    first = graphql_calculation(first_body)
    report.add(PASS if is_expected_result(first) else FAIL, "GraphQL calculation")
    _, history_body = graphql(ctx, tokens.id_token, HISTORY_QUERY, {"limit": 50, "since": since})
    ids = graphql_history_ids(history_body)
    report.add(
        PASS if ids is not None and tx_id in ids else FAIL, "GraphQL history lists the calculation"
    )
    _, second_body = graphql(ctx, tokens.id_token, CALCULATE_MUTATION, calculate_variables(tx_id))
    _, after_body = graphql(ctx, tokens.id_token, HISTORY_QUERY, {"limit": 50, "since": since})
    repeated = graphql_calculation(second_body)
    rows = (graphql_history_ids(after_body) or []).count(tx_id)
    same = (
        first is not None and repeated is not None and repeated.get("result") == first.get("result")
    )
    report.add(
        PASS if same and rows == 1 else FAIL, "GraphQL idempotent repeat (same result, one row)"
    )


# --- WebSocket -------------------------------------------------------------------------------------------


def ws_exchange(ctx: Context, token: str, tx_id: str) -> dict[str, Any]:
    message = json.dumps(
        {"action": "calculate", "txId": tx_id, "a": "6", "b": "7", "op": "MULTIPLY"}
    )
    with ctx.connector(ctx.outputs.ws_url, {"Authorization": token}, (WS_SUBPROTOCOL,)) as socket:
        socket.send(message)
        reply = json.loads(socket.recv(RECV_SECONDS))
    return reply if isinstance(reply, dict) else {}


def ws_result_ok(reply: dict[str, Any]) -> bool:
    calculation = reply.get("calculation")
    return (
        reply.get("type") == "result"
        and isinstance(calculation, dict)
        and calculation.get("result") == 42
    )


def check_websocket(ctx: Context, report: Report, tokens: Tokens) -> None:
    tx_id = str(uuid.uuid4())
    first = ws_exchange(ctx, tokens.id_token, tx_id)
    report.add(PASS if ws_result_ok(first) else FAIL, "WebSocket calculation")
    second = ws_exchange(ctx, tokens.id_token, tx_id)
    report.add(
        PASS if ws_result_ok(first) and second == first else FAIL, "WebSocket idempotent repeat"
    )


# --- Access token refused (N5) ---------------------------------------------------------------------------


def graphql_refused(status: int, body: dict[str, Any]) -> bool:
    """Refused by HTTP 401/403 or by an `UnauthorizedException` error; a validation error is not a refusal."""
    if status in REFUSED_STATUSES:
        return True
    errors = body.get("errors")
    return (
        graphql_calculation(body) is None
        and graphql_history_ids(body) is None
        and isinstance(errors, list)
        and any(
            isinstance(error, dict) and error.get("errorType") in UNAUTHORIZED_TYPES
            for error in errors
        )
    )


def ws_refused(ctx: Context, token: str) -> bool:
    try:
        with ctx.connector(ctx.outputs.ws_url, {"Authorization": token}, (WS_SUBPROTOCOL,)):
            return False
    except Refused as refusal:
        return refusal.status in REFUSED_STATUSES


def check_access_token_refused(ctx: Context, report: Report, tokens: Tokens) -> None:
    status, body = graphql(
        ctx, tokens.access_token, CALCULATE_MUTATION, calculate_variables(str(uuid.uuid4()))
    )
    report.add(
        PASS if graphql_refused(status, body) else FAIL,
        "N5 access token refused by GraphQL calculate",
    )
    status, body = graphql(ctx, tokens.access_token, HISTORY_QUERY, {"limit": 1})
    report.add(
        PASS if graphql_refused(status, body) else FAIL,
        "N5 access token refused by GraphQL history",
    )
    report.add(
        PASS if ws_refused(ctx, tokens.access_token) else FAIL,
        "N5 access token refused by the WebSocket",
    )


# --- Events (ops) ----------------------------------------------------------------------------------------


def auth_subprotocol(http_domain: str, token: str) -> str:
    header = json.dumps({"host": http_domain, "Authorization": token})
    return "header-" + base64.urlsafe_b64encode(header.encode()).decode().rstrip("=")


def read_message(socket: Socket) -> dict[str, Any]:
    message = json.loads(socket.recv(RECV_SECONDS))
    return message if isinstance(message, dict) else {}


def expect_type(socket: Socket, kind: str, sub_id: str | None) -> dict[str, Any]:
    """Read until a message of `kind` arrives; `subscribe_error` raises SubscriptionRefused."""
    for _ in range(HANDSHAKE_READS):
        message = read_message(socket)
        if message.get("type") == kind and (sub_id is None or message.get("id") == sub_id):
            return message
        if message.get("type") == "subscribe_error" and message.get("id") == sub_id:
            raise SubscriptionRefused(error_kind(message))
        if message.get("type") == "connection_error":
            raise SubscriptionRefused(error_kind(message, "connection_error"))
    raise TimeoutError


def error_kind(message: dict[str, Any], fallback: str = "subscribe_error") -> str:
    errors = message.get("errors")
    first = errors[0] if isinstance(errors, list) and errors else None
    name = str(first.get("errorType", "")) if isinstance(first, dict) else ""
    return name if name.isalpha() and len(name) <= 64 else fallback


@contextmanager
def ops_subscription(ctx: Context, token: str) -> Iterator[tuple[Socket, str]]:
    """Open the Events connection and subscribe to `/ops/operations`; raises SubscriptionRefused when refused."""
    url = f"wss://{ctx.outputs.events_realtime_domain}/event/realtime"
    protocols = (EVENTS_SUBPROTOCOL, auth_subprotocol(ctx.outputs.events_http_domain, token))
    try:
        with ctx.connector(url, {}, protocols) as socket:
            socket.send(json.dumps({"type": "connection_init"}))
            expect_type(socket, "connection_ack", None)
            sub_id = str(uuid.uuid4())
            socket.send(
                json.dumps(
                    {
                        "type": "subscribe",
                        "id": sub_id,
                        "channel": OPS_CHANNEL,
                        "authorization": {
                            "host": ctx.outputs.events_http_domain,
                            "Authorization": token,
                        },
                    }
                )
            )
            expect_type(socket, "subscribe_success", sub_id)
            yield socket, sub_id
    except Refused as refusal:
        if refusal.status not in REFUSED_STATUSES:
            raise
        raise SubscriptionRefused("http") from None


def check_ops_denied(ctx: Context, report: Report, tokens: Tokens) -> None:
    name = "N8 ops subscription refused for a user outside the operators group"
    try:
        with ops_subscription(ctx, tokens.id_token):
            report.add(FAIL, name, "the subscription was accepted")
    except SubscriptionRefused as refusal:
        if refusal.kind in UNAUTHORIZED_TYPES:
            report.add(PASS, name, f"refused ({refusal.kind})")
        else:
            report.add(FAIL, name, f"refused, but not as unauthorized ({refusal.kind})")


def operation_event_seen(socket: Socket, tx_id: str) -> bool:
    for _ in range(EVENT_READS):
        try:
            message = read_message(socket)
        except TimeoutError:
            continue
        if message.get("type") != "data":
            continue
        event = message.get("event")
        items = event if isinstance(event, list) else [event]
        if any(_event_has_tx(item, tx_id) for item in items):
            return True
    return False


def _event_has_tx(item: object, tx_id: str) -> bool:
    try:
        decoded = json.loads(item) if isinstance(item, str) else None
    except ValueError:
        return False
    return isinstance(decoded, dict) and decoded.get("txId") == tx_id


def check_ops_receives(ctx: Context, report: Report, user: TemporaryUser, client_id: str) -> None:
    name = "ops operator receives the event on /ops/operations"
    if not group_exists(ctx.clients["cognito"], ctx.outputs.user_pool_id, ctx.ops_group):
        report.add(SKIP, name, "the operators group does not exist yet (backlog B002)")
        return
    user.add_to_group(ctx.ops_group)
    fresh = user.sign_in(
        client_id, ctx.masker
    )  # the group claim is only in tokens issued after the change
    tx_id = str(uuid.uuid4())
    try:
        with ops_subscription(ctx, fresh.id_token) as (socket, _):
            ws_exchange(ctx, fresh.id_token, tx_id)
            seen = operation_event_seen(socket, tx_id)
    except SubscriptionRefused as refusal:
        report.add(FAIL, name, f"the subscription was refused ({refusal.kind})")
        return
    report.add(PASS if seen else FAIL, name)


# --- Logs and alarm --------------------------------------------------------------------------------------


def check_publisher_logs(ctx: Context, report: Report, since_ms: int) -> None:
    name = "ops-publisher logs show activity and no errors"
    group = e2e_env.lambda_log_group("ops-publisher", ctx.env)
    logs = ctx.clients["logs"]
    lines = poll(
        LOG_ATTEMPTS,
        LOG_DELAY_SECONDS,
        ctx.sleep,
        lambda: log_messages(logs, group, since_ms) or None,
    )
    if lines is None:
        report.add(FAIL, name, "no log line since the start of the run")
        return
    errors = log_messages(logs, group, since_ms, '{ $.level = "ERROR" }')
    report.add(PASS if not errors else FAIL, name, f"{len(lines)} lines, {len(errors)} errors")


def parse_access_line(message: str) -> dict[str, Any]:
    try:
        line = json.loads(message)
    except ValueError:
        return {}
    return line if isinstance(line, dict) else {}


def found_types(messages: list[str]) -> set[str]:
    return {str(parse_access_line(item).get("eventType")) for item in messages}


def check_access_logs(ctx: Context, report: Report, since_ms: int) -> None:
    group = f"/aws/apigateway/apig-{e2e_env.PREFIX}-{ctx.env}"
    logs = ctx.clients["logs"]
    name = "WebSocket access log lines for connect, message and disconnect"

    def complete() -> list[str] | None:
        messages = log_messages(logs, group, since_ms)
        return messages if set(ACCESS_EVENT_TYPES) <= found_types(messages) else None

    messages = poll(LOG_ATTEMPTS, LOG_DELAY_SECONDS, ctx.sleep, complete)
    if messages is not None:
        problems = access_line_problems(messages, ctx.masker)
        report.add(FAIL if problems else PASS, name, problems)
        return
    messages = log_messages(logs, group, since_ms)
    if not messages:
        report.add(
            RECORD, name, "no access log line was delivered (criterion 8.4: record the deviation)"
        )
        return
    missing = [kind for kind in ACCESS_EVENT_TYPES if kind not in found_types(messages)]
    report.add(FAIL, name, "missing event types: " + ", ".join(missing))


def access_line_problems(messages: list[str], masker: Masker) -> str:
    """The lines must hold no registered secret and only an 8-character sub prefix."""
    for message in messages:
        if masker.mask(message) != message:
            return "an access log line holds a token or identifier"
        prefix = parse_access_line(message).get("subPrefix")
        if isinstance(prefix, str) and len(prefix) > 8:
            return "an access log line holds more than the 8-character sub prefix"
    return ""


def check_alarm(ctx: Context, report: Report) -> None:
    cloudwatch = ctx.clients["cloudwatch"]
    name = "synthetic alarm state change and return to OK"
    changed = False
    try:
        cloudwatch.set_alarm_state(
            AlarmName=ctx.alarm_name, StateValue="ALARM", StateReason="e2e synthetic state change"
        )
        changed = True
        in_alarm = alarm_state(cloudwatch, ctx.alarm_name) == "ALARM"
    finally:
        if changed:
            cloudwatch.set_alarm_state(
                AlarmName=ctx.alarm_name, StateValue="OK", StateReason="e2e synthetic return to OK"
            )
    back = alarm_state(cloudwatch, ctx.alarm_name) == "OK"
    report.add(
        PASS if in_alarm and back else FAIL, name, "the owner confirms the e-mail (criterion 7.4)"
    )
