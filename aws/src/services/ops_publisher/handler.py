"""DynamoDB stream Lambda: publishes `operation` events of new calculations to AppSync Events.

Thin entrypoint. Only INSERT records are considered. Publishing is best effort: a publish problem
is logged with counts and txIds and never fails the batch. At the first record that cannot be
parsed the handler publishes the events before it and reports that record and every later one as
batch item failures: Lambda retries from there (bisecting the batch to isolate the poison record),
so no event is published twice. The full user id is never logged or published.

Time budget: the publish calls get a deadline of "remaining invocation time minus a safety margin".
With the 30 s function timeout and a 3 s margin no new request starts after about 27 s; the
request timeout is capped by what is left, so the worst case is the margin plus one socket
operation (the transport timeout is per operation, not total). Batches that do not fit in the
budget are counted as failed and logged; the invocation still returns normally.
"""

import time
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from aws_lambda_powertools import Logger, Tracer
from aws_lambda_powertools.utilities.typing import LambdaContext
from boto3.dynamodb.types import TypeDeserializer

from calc_core.application.ports.event_publisher import PublishResult
from calc_core.config.container import Settings, build_event_publisher
from calc_core.domain.models import CalcSource, CalcStatus, Operation

OPERATIONS_CHANNEL = "/ops/operations"
ERRORS_CHANNEL = "/ops/errors"
USER_PREFIX_LENGTH = 8
MAX_TEXT_LENGTH = 128
TRANSPORTS = {CalcSource.SINGLE.value: "graphql", CalcSource.WS.value: "websocket"}

SAFETY_MARGIN_SECONDS = 3.0

logger = Logger()
tracer = Tracer()


_settings = Settings.from_env()
_publisher = build_event_publisher(_settings)
_deserializer = TypeDeserializer()


class _MalformedRecordError(Exception):
    """The stream record does not hold a valid calculation."""


@tracer.capture_lambda_handler
@logger.inject_lambda_context(clear_state=True)
def lambda_handler(event: dict[str, Any], context: LambdaContext) -> dict[str, Any]:
    remaining_seconds = context.get_remaining_time_in_millis() / 1000
    deadline = time.monotonic() + remaining_seconds - SAFETY_MARGIN_SECONDS
    records = event.get("Records", [])
    failures: list[dict[str, str]] = []
    events: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, Mapping) or record.get("eventName") != "INSERT":
            continue
        identifier = _identifier(record)
        try:
            events.append(_to_operation_event(record))
        except _MalformedRecordError as error:
            logger.warning(
                "malformed record",
                extra={"sequenceNumber": identifier, "reason": str(error)},
            )
            if identifier:
                failures = _failures_from(records[index:])
                break
    _publish_all(events, deadline)
    return {"batchItemFailures": failures}


def _failures_from(records: list[Any]) -> list[dict[str, str]]:
    identifiers = (_identifier(item) for item in records if isinstance(item, Mapping))
    return [{"itemIdentifier": identifier} for identifier in identifiers if identifier]


def _identifier(record: Mapping[str, Any]) -> str:
    stream = record.get("dynamodb")
    sequence = stream.get("SequenceNumber") if isinstance(stream, Mapping) else None
    candidate = sequence if isinstance(sequence, str) and sequence else record.get("eventID")
    return candidate if isinstance(candidate, str) else ""


def _to_operation_event(record: Mapping[str, Any]) -> dict[str, Any]:
    stream = record.get("dynamodb")
    image = stream.get("NewImage") if isinstance(stream, Mapping) else None
    if not isinstance(image, Mapping) or not image:
        raise _MalformedRecordError("NewImage is missing")
    try:
        item = {key: _deserializer.deserialize(value) for key, value in image.items()}
    except Exception as error:
        raise _MalformedRecordError(f"NewImage cannot be deserialized ({type(error).__name__})") from None
    status = _status(item.get("status"))
    return {
        "type": "operation",
        "txId": _text(item, "txId"),
        "user": _text(item, "userId")[:USER_PREFIX_LENGTH] + "...",
        "a": _number(item.get("a"), "a"),
        "b": _number(item.get("b"), "b"),
        "op": _operation(item.get("op")),
        "result": _optional_number(item.get("result"), "result"),
        "errorCode": _optional_text(item, "errorCode"),
        "status": status,
        "transport": _transport(_text(item, "source")),
        "createdAt": _text(item, "createdAt"),
    }


def _text(item: Mapping[str, Any], name: str) -> str:
    value = item.get(name)
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT_LENGTH:
        raise _MalformedRecordError(f"{name} must be a short non-empty string")
    return value


def _optional_text(item: Mapping[str, Any], name: str) -> str | None:
    return None if item.get(name) is None else _text(item, name)


def _number(value: object, name: str) -> str:
    # str(Decimal) keeps every stored digit; a float would round.
    if not isinstance(value, Decimal) or not value.is_finite():
        raise _MalformedRecordError(f"{name} must be a finite number")
    return str(value)


def _optional_number(value: object, name: str) -> str | None:
    return None if value is None else _number(value, name)


def _operation(value: object) -> str:
    try:
        return Operation(str(value)).value
    except ValueError:
        raise _MalformedRecordError("op is not supported") from None


def _status(value: object) -> str:
    try:
        return CalcStatus(str(value)).value
    except ValueError:
        raise _MalformedRecordError("status is not supported") from None


def _transport(source: str) -> str:
    return TRANSPORTS.get(source, source)


def _publish_all(events: list[dict[str, Any]], deadline: float) -> None:
    if not events:
        return
    _publish(OPERATIONS_CHANNEL, events, deadline)
    errors = [item for item in events if item["status"] == CalcStatus.ERROR.value]
    if errors:
        _publish(ERRORS_CHANNEL, errors, deadline)


def _publish(channel: str, events: list[dict[str, Any]], deadline: float) -> None:
    tx_ids = [str(item["txId"]) for item in events]
    try:
        result = _publisher.publish(channel, events, deadline)
    except Exception:
        # Best effort: a publishing problem must never fail the batch.
        logger.exception(
            "events not published",
            extra={"channel": channel, "failed": len(events), "txIds": tx_ids},
        )
        return
    _log_result(channel, result, tx_ids)


def _log_result(channel: str, result: PublishResult, tx_ids: list[str]) -> None:
    if result.failed:
        logger.warning(
            "some events not published",
            extra={
                "channel": channel,
                "published": result.published,
                "failed": result.failed,
                "txIds": tx_ids,
            },
        )
        return
    logger.info("events published", extra={"channel": channel, "published": result.published})
