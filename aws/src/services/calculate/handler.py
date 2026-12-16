"""AppSync direct Lambda resolver for `Mutation.calculate`.

Thin entrypoint: reads the event, adds idempotency and logging, calls the use case and maps the
result. Floats appear only in the response built here.
"""

from collections.abc import Mapping
from typing import Any

from aws_lambda_powertools import Logger, Tracer
from aws_lambda_powertools.utilities.idempotency import (
    DynamoDBPersistenceLayer,
    IdempotencyConfig,
    idempotent_function,
)
from aws_lambda_powertools.utilities.idempotency.exceptions import IdempotencyValidationError
from aws_lambda_powertools.utilities.typing import LambdaContext

from calc_core.application.use_cases.calculate import (
    CalculateCommand,
    idempotency_payload,
    validate_command,
)
from calc_core.config.container import Settings, build_calculate_use_case
from calc_core.domain import ids
from calc_core.domain.errors import ValidationError
from calc_core.domain.models import Calculation, Operation
from calc_core.domain.operands import to_operand
from calc_core.domain.serialization import decimal_to_float

IDEMPOTENCY_SECONDS = 24 * 60 * 60

logger = Logger()
tracer = Tracer()

_settings = Settings.from_env()
_use_case = build_calculate_use_case(_settings)
_idempotency_config = IdempotencyConfig(
    event_key_jmespath="join(':', [sub, txId])",
    payload_validation_jmespath="[a, b, op]",
    expires_after_seconds=IDEMPOTENCY_SECONDS,
)
_persistence = DynamoDBPersistenceLayer(table_name=_settings.table_idempotency)


# AppSync reports the exception class name as `errorType`, so the names below are part of the API
# contract and deliberately not CapWords.
class IDEMPOTENCY_CONFLICT(Exception):  # noqa: N801, N818
    """The same txId arrived with a different payload."""


class INVALID_REQUEST(Exception):  # noqa: N801, N818
    """Generic client error for malformed input."""


class UNAUTHORIZED(Exception):  # noqa: N818
    """The caller did not present an ID token."""


class INTERNAL_ERROR(Exception):  # noqa: N801, N818
    """Generic server error; the real cause is only in the logs."""


@tracer.capture_lambda_handler
@logger.inject_lambda_context(clear_state=True)
def lambda_handler(event: dict[str, Any], context: LambdaContext) -> dict[str, Any]:
    sub = _subject(event)
    _require_id_token(event)
    correlation_id = _correlation_id(event)
    logger.append_keys(correlationId=correlation_id, userId=sub[:8])
    _idempotency_config.register_lambda_context(context)
    try:
        command = _parse_command(event, sub, correlation_id)
        validate_command(command)
        response = _calculate(request=idempotency_payload(command), command=command)
    except ValidationError as error:
        logger.warning("request rejected", extra={"reason": str(error)})
        raise INVALID_REQUEST("Invalid request") from None
    except IdempotencyValidationError:
        logger.warning("idempotency conflict", extra={"txId": command.tx_id})
        raise IDEMPOTENCY_CONFLICT("txId was already used with a different payload") from None
    except Exception:
        # DynamoDB errors, in-progress or persistence-layer idempotency errors, and any bug.
        logger.exception("calculation failed")
        raise INTERNAL_ERROR("Internal error") from None
    logger.info("calculation completed", extra={"txId": response["txId"], "status": response["status"]})
    return response  # type: ignore[no-any-return]


@idempotent_function(  # type: ignore[untyped-decorator]  # Powertools returns Any
    data_keyword_argument="request",
    persistence_store=_persistence,
    config=_idempotency_config,
)
def _calculate(*, request: dict[str, str], command: CalculateCommand) -> dict[str, Any]:
    # `request` is the payload Powertools hashes; the command is what the use case executes.
    return _to_response(_use_case.execute(command))


def _subject(event: Mapping[str, Any]) -> str:
    try:
        return str(event["identity"]["sub"])
    except KeyError, TypeError:
        logger.exception("request without caller identity")
        raise INVALID_REQUEST("Invalid request") from None


def _require_id_token(event: Mapping[str, Any]) -> None:
    # AppSync also accepts access tokens; this entry point is for ID tokens only (fail closed).
    claims = event["identity"].get("claims")
    if not isinstance(claims, Mapping) or claims.get("token_use") != "id":
        logger.warning("request refused", extra={"reason": "bad_token_use"})
        raise UNAUTHORIZED("Unauthorized")


def _correlation_id(event: Mapping[str, Any]) -> str:
    headers = {str(k).lower(): v for k, v in (event.get("request") or {}).get("headers", {}).items()}
    candidate = headers.get("x-correlation-id")
    if isinstance(candidate, str) and ids.is_valid_correlation_id(candidate):
        return candidate
    return ids.generate_correlation_id()


def _parse_command(event: Mapping[str, Any], sub: str, correlation_id: str) -> CalculateCommand:
    raw = (event.get("arguments") or {}).get("input")
    if not isinstance(raw, Mapping):
        raise ValidationError("input is required")
    try:
        op = Operation(str(raw.get("op")))
    except ValueError:
        raise ValidationError("op must be one of ADD, SUBTRACT, MULTIPLY, DIVIDE") from None
    return CalculateCommand(
        user_id=sub,
        tx_id=str(raw.get("txId")),
        a=to_operand(raw.get("a"), "a"),
        b=to_operand(raw.get("b"), "b"),
        op=op,
        correlation_id=correlation_id,
    )


def _to_response(calculation: Calculation) -> dict[str, Any]:
    return {
        "txId": calculation.tx_id,
        "a": decimal_to_float(calculation.a),
        "b": decimal_to_float(calculation.b),
        "op": calculation.op.value,
        "result": None if calculation.result is None else decimal_to_float(calculation.result),
        "status": calculation.status.value,
        "errorCode": calculation.error_code.value if calculation.error_code else None,
        "source": calculation.source.value,
        "batchId": calculation.batch_id,
        "createdAt": calculation.created_at,
    }
