"""API Gateway WebSocket Lambda proxy handler: session events and the `calculate` route.

Thin entrypoint. Identity comes only from the authorizer context (`requestContext.authorizer`),
never from the message. Client errors never raise: they are returned as an error body so the
route response delivers them to the caller. On `$connect` the response echoes the marker subprotocol
when the client offered it (read through the shared parser of `calc_core`), never the token entry.
Tokens, headers, the full subject and the raw body are never logged.
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from aws_lambda_powertools import Logger, Tracer
from aws_lambda_powertools.utilities.idempotency import (
    DynamoDBPersistenceLayer,
    IdempotencyConfig,
    idempotent_function,
)
from aws_lambda_powertools.utilities.idempotency.exceptions import (
    IdempotencyAlreadyInProgressError,
    IdempotencyValidationError,
)
from aws_lambda_powertools.utilities.typing import LambdaContext

from calc_core.application.use_cases.calculate import CalculateCommand, idempotency_payload, validate_command
from calc_core.config.container import (
    Settings,
    build_calculate_use_case,
    build_event_publisher,
)
from calc_core.domain import ids
from calc_core.domain.errors import ValidationError
from calc_core.domain.models import CalcSource, Calculation, Operation
from calc_core.domain.operands import to_operand
from calc_core.domain.serialization import decimal_to_float
from calc_core.transport.subprotocol import ECHO_HEADERS, parse_offered_subprotocols

IDEMPOTENCY_SECONDS = 24 * 60 * 60
MAX_BODY_BYTES = 1024
SUB_PREFIX_LENGTH = 8
SESSIONS_CHANNEL = "/ops/sessions"
SESSION_ROUTES = ("$connect", "$disconnect")
# Session events are best effort and run inside $connect/$disconnect: keep the budget tiny.
SESSION_PUBLISH_ATTEMPTS = 1
SESSION_PUBLISH_TIMEOUT_SECONDS = 1.0

logger = Logger()
tracer = Tracer()

_settings = Settings.from_env()
_use_case = build_calculate_use_case(_settings)
_publisher = build_event_publisher(
    _settings,
    max_attempts=SESSION_PUBLISH_ATTEMPTS,
    timeout_seconds=SESSION_PUBLISH_TIMEOUT_SECONDS,
)
_idempotency_config = IdempotencyConfig(
    event_key_jmespath="join(':', [sub, txId])",
    payload_validation_jmespath="[a, b, op]",
    expires_after_seconds=IDEMPOTENCY_SECONDS,
)
_persistence = DynamoDBPersistenceLayer(table_name=_settings.table_idempotency)


class _Unauthenticated(Exception):  # noqa: N818 - control flow signal
    """The event carries no authorizer identity."""


# Responses and errors stay out of X-Ray, and the event is never logged: both can carry the offered token.
@tracer.capture_lambda_handler(capture_response=False, capture_error=False)
@logger.inject_lambda_context(clear_state=True, log_event=False)
def lambda_handler(event: dict[str, Any], context: LambdaContext) -> dict[str, Any]:
    raw_context = event.get("requestContext")
    request_context: Mapping[str, Any] = raw_context if isinstance(raw_context, Mapping) else {}
    route = str(request_context.get("routeKey", ""))
    logger.append_keys(correlationId=str(request_context.get("requestId", "")), route=route)
    _idempotency_config.register_lambda_context(context)
    try:
        sub, sub_prefix = _identity(request_context)
    except _Unauthenticated:
        if route == "$disconnect":
            # The disconnect event may carry no authorizer context; it must never fail.
            logger.warning("disconnect without authorizer identity, session event skipped")
            return {"statusCode": 200}
        logger.warning("request without authorizer identity")
        if route in SESSION_ROUTES:
            return {"statusCode": 403}
        return _error_reply("UNAUTHORIZED", "Unauthorized")
    logger.append_keys(userId=sub_prefix)
    if route in SESSION_ROUTES:
        reply = _session_event(route, sub_prefix, str(request_context.get("connectionId", "")))
        if route == "$connect" and parse_offered_subprotocols(event.get("headers")).marker_offered:
            reply["headers"] = dict(ECHO_HEADERS)
        return reply
    if route == "calculate":
        return _calculate_route(event.get("body"), sub)
    logger.info("unknown action")
    return _error_reply("UNKNOWN_ACTION")


def _identity(request_context: Mapping[str, Any]) -> tuple[str, str]:
    authorizer = request_context.get("authorizer")
    if not isinstance(authorizer, Mapping):
        raise _Unauthenticated
    sub = authorizer.get("sub")
    if not isinstance(sub, str) or not sub:
        raise _Unauthenticated
    prefix = authorizer.get("subPrefix")
    return sub, prefix if isinstance(prefix, str) and prefix else sub[:SUB_PREFIX_LENGTH]


def _session_event(route: str, sub_prefix: str, connection_id: str) -> dict[str, Any]:
    state = "connected" if route == "$connect" else "disconnected"
    event = {
        "type": "session",
        "event": state,
        "user": f"{sub_prefix}...",  # same format as the operation events of the publisher
        "connectionId": connection_id,
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }
    try:
        _publisher.publish(SESSIONS_CHANNEL, [event])
    except Exception:
        # Best effort: a publishing problem must never fail the connect or disconnect.
        logger.exception("session event not published")
    logger.info("session event", extra={"event": state})
    return {"statusCode": 200}


def _calculate_route(body: object, sub: str) -> dict[str, Any]:
    try:
        command = _parse_command(body, sub)
        validate_command(command)
        response = _calculate(request=idempotency_payload(command), command=command)
    except ValidationError as error:
        logger.warning("request rejected", extra={"reason": str(error)})
        return _error_reply("INVALID_REQUEST", "Invalid request")
    except IdempotencyValidationError:
        logger.warning("idempotency conflict")
        return _error_reply("IDEMPOTENCY_CONFLICT", "txId was already used with a different payload")
    except IdempotencyAlreadyInProgressError:
        logger.warning("request in progress")
        return _error_reply("IN_PROGRESS", "Request in progress, retry")
    except Exception:
        # DynamoDB errors, persistence-layer idempotency errors, and any bug.
        logger.exception("calculation failed")
        return _error_reply("INTERNAL_ERROR", "Internal error")
    logger.info("calculation completed", extra={"txId": response["txId"], "status": response["status"]})
    return _reply({"type": "result", "calculation": response})


@idempotent_function(  # type: ignore[untyped-decorator]  # Powertools returns Any
    data_keyword_argument="request",
    persistence_store=_persistence,
    config=_idempotency_config,
)
def _calculate(*, request: dict[str, str], command: CalculateCommand) -> dict[str, Any]:
    # `request` is the payload Powertools hashes; the command is what the use case executes.
    return _to_calculation(_use_case.execute(command))


def _parse_command(body: object, sub: str) -> CalculateCommand:
    if not isinstance(body, str) or len(body.encode("utf-8")) > MAX_BODY_BYTES:
        raise ValidationError("body must be a string of at most 1024 bytes")
    try:
        message = json.loads(body, parse_constant=_reject_constant)
    except ValueError, RecursionError:
        raise ValidationError("body must be valid JSON") from None
    if not isinstance(message, dict):
        raise ValidationError("body must be a JSON object")
    try:
        op = Operation(str(message.get("op")))
    except ValueError:
        raise ValidationError("op must be one of ADD, SUBTRACT, MULTIPLY, DIVIDE") from None
    return CalculateCommand(
        user_id=sub,
        tx_id=str(message.get("txId")),
        a=to_operand(message.get("a"), "a", allow_text=True),
        b=to_operand(message.get("b"), "b", allow_text=True),
        op=op,
        correlation_id=ids.generate_correlation_id(),
        source=CalcSource.WS,
    )


def _reject_constant(name: str) -> None:
    raise ValueError(f"constant {name} is not allowed")


def _to_calculation(calculation: Calculation) -> dict[str, Any]:
    return {
        "txId": calculation.tx_id,
        "a": decimal_to_float(calculation.a),
        "b": decimal_to_float(calculation.b),
        "op": calculation.op.value,
        "result": None if calculation.result is None else decimal_to_float(calculation.result),
        "status": calculation.status.value,
        "errorCode": calculation.error_code.value if calculation.error_code else None,
        "source": calculation.source.value,
        "createdAt": calculation.created_at,
    }


def _reply(body: dict[str, Any]) -> dict[str, Any]:
    return {"statusCode": 200, "body": json.dumps(body, allow_nan=False)}


def _error_reply(code: str, message: str | None = None) -> dict[str, Any]:
    body = {"type": "error", "code": code}
    if message:
        body["message"] = message
    return _reply(body)
