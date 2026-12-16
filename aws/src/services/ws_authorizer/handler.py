"""API Gateway WebSocket REQUEST authorizer for `$connect`.

Verifies the Cognito ID token and returns an IAM policy. The audience must be exactly one of the
ids in ALLOWED_CLIENT_IDS (comma separated); a list audience is refused. The token comes from the
first source present, with no fall-through once a source is present: the `Authorization` header
(CLI), then the subprotocol entry `token.<id token>` offered with the marker `oecalc.v1` (browsers
cannot set headers on a WebSocket), then, only when ACCEPT_QUERY_TOKEN is `true` (dev), the single
`token` query string parameter. The subprotocol is read by the shared parser of `calc_core`.
Fails closed: any error, missing token or missing configuration produces a Deny. The event, the
token and the headers are never logged.
"""

import logging
import os
import time
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

import jwt
from aws_lambda_powertools import Logger
from aws_lambda_powertools.utilities.typing import LambdaContext

from calc_core.transport.subprotocol import MAX_TOKEN_CHARS, SubprotocolVerdict, parse_offered_subprotocols

ALGORITHMS = ["RS256"]
LEEWAY_SECONDS = 10
JWKS_TIMEOUT_SECONDS = 3
JWKS_LIFESPAN_SECONDS = 3600
SUB_PREFIX_LENGTH = 8
BEARER_PREFIX = "bearer "
QUERY_PARAMETER = "token"
# An unknown `kid` makes PyJWKClient refetch the key set; this bounds the outbound calls.
JWKS_REFETCH_COOLDOWN_SECONDS = 60

logger = Logger()
for _noisy in ("urllib3", "botocore", "boto3"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)


class _JwksCooldown(Exception):  # noqa: N818 - control flow signal
    """The key set was fetched too recently to fetch it again."""


class _CooldownJWKClient(jwt.PyJWKClient):
    """PyJWKClient that refuses to refetch the key set more than once per cooldown."""

    _last_fetch: float | None = None

    def fetch_data(self) -> Any:
        now = time.monotonic()
        last = self._last_fetch
        if last is not None and now - last < JWKS_REFETCH_COOLDOWN_SECONDS:
            raise _JwksCooldown
        data = super().fetch_data()
        self._last_fetch = now  # armed only after a success, so a failed fetch is retried at once
        return data


class Rejected(Exception):  # noqa: N818 - control flow signal carrying a reason code
    """The request must be denied; `reason` is a short code that is safe to log."""

    def __init__(self, reason: str, error_type: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.error_type = error_type


# log_event is off explicitly: an environment switch must never dump the event, which carries the token.
@logger.inject_lambda_context(clear_state=True, log_event=False)
def lambda_handler(event: dict[str, Any], context: LambdaContext) -> dict[str, Any]:
    method_arn = str(event.get("methodArn", ""))
    try:
        sub = _authenticate(event)
    except Rejected as rejection:
        return _deny(method_arn, rejection.reason, rejection.error_type)
    except Exception as error:
        return _deny(method_arn, "error", type(error).__name__)
    logger.info("authorizer decision", extra={"decision": "Allow", "subPrefix": sub[:SUB_PREFIX_LENGTH]})
    # principalId is the short prefix so no API Gateway log can ever show the full sub.
    prefix = sub[:SUB_PREFIX_LENGTH]
    return _policy(prefix, "Allow", method_arn, {"sub": sub, "subPrefix": prefix})


def _authenticate(event: Mapping[str, Any]) -> str:
    client_ids = _allowed_client_ids()
    pool_id = os.environ.get("USER_POOL_ID", "")
    region = os.environ.get("AWS_REGION", "")
    if not (client_ids and pool_id and region):
        raise Rejected("misconfigured")
    token = _extract_token(event)
    issuer = f"https://cognito-idp.{region}.amazonaws.com/{pool_id}"
    claims = _verify(token, issuer, client_ids)
    if claims.get("token_use") != "id":
        raise Rejected("bad_token_use")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise Rejected("invalid_token")
    return sub


def _allowed_client_ids() -> frozenset[str]:
    configured = os.environ.get("ALLOWED_CLIENT_IDS", "")
    return frozenset(item.strip() for item in configured.split(",") if item.strip())


def _extract_token(event: Mapping[str, Any]) -> str:
    headers = event.get("headers")
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if str(name).lower() == "authorization":
                return _clean(value)  # a present header decides: no fallback
    offered = parse_offered_subprotocols(headers)
    if offered.present:  # a present subprotocol decides: no fallback to the query
        if offered.verdict is not SubprotocolVerdict.OK or offered.token is None:
            raise Rejected(offered.verdict.value)
        return _clean(offered.token)
    if os.environ.get("ACCEPT_QUERY_TOKEN") != "true":
        raise Rejected("missing_token")
    return _clean(_query_token(event))


def _query_token(event: Mapping[str, Any]) -> object:
    multi = event.get("multiValueQueryStringParameters")
    if isinstance(multi, Mapping) and QUERY_PARAMETER in multi:
        values = multi[QUERY_PARAMETER]
        if not isinstance(values, list) or len(values) != 1:
            raise Rejected("bad_query_token")
        return values[0]
    # Assumption: API Gateway always sends the multi-value form too, so this fallback is only for
    # events that cannot carry duplicates.
    single = event.get("queryStringParameters")
    return single.get(QUERY_PARAMETER) if isinstance(single, Mapping) else None


def _clean(value: object) -> str:
    if not isinstance(value, str):
        raise Rejected("missing_token")
    if len(value) > MAX_TOKEN_CHARS:
        raise Rejected("token_too_large")
    value = value.strip()
    if value.lower().startswith(BEARER_PREFIX):
        value = value[len(BEARER_PREFIX) :].strip()
    if not value:
        raise Rejected("missing_token")
    return value


def _verify(token: str, issuer: str, client_ids: frozenset[str]) -> dict[str, Any]:
    try:
        key = _fetch_key(token, issuer)
        claims: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=ALGORITHMS,
            issuer=issuer,
            leeway=LEEWAY_SECONDS,
            # The audience is checked below by exact membership: PyJWT would accept a list.
            options={"require": ["exp", "iss", "aud", "sub"], "verify_aud": False},
        )
    except jwt.ExpiredSignatureError:
        raise Rejected("expired") from None
    except jwt.InvalidIssuerError:
        raise Rejected("bad_issuer") from None
    except _JwksCooldown:
        raise Rejected("jwks_cooldown") from None
    except (jwt.PyJWKClientConnectionError, OSError) as error:
        raise Rejected("jwks_unavailable", type(error).__name__) from None
    except jwt.PyJWTError:
        raise Rejected("invalid_token") from None
    audience = claims.get("aud")
    if not isinstance(audience, str) or audience not in client_ids:
        raise Rejected("bad_audience")
    return claims


@lru_cache(maxsize=1)
def _jwks_client(url: str) -> jwt.PyJWKClient:
    # One client per container: it caches the key set, so warm invocations make no network call.
    return _CooldownJWKClient(url, cache_keys=True, lifespan=JWKS_LIFESPAN_SECONDS, timeout=JWKS_TIMEOUT_SECONDS)


def _fetch_key(token: str, issuer: str) -> Any:
    client = _jwks_client(f"{issuer}/.well-known/jwks.json")
    return client.get_signing_key_from_jwt(token).key


def _deny(method_arn: str, reason: str, error_type: str | None = None) -> dict[str, Any]:
    if error_type is None:
        logger.warning("authorizer decision", extra={"decision": "Deny", "reason": reason})
    else:
        # Infrastructure or unexpected failure: log the exception type only, never token or headers.
        logger.error(
            "authorizer decision",
            extra={"decision": "Deny", "reason": reason, "errorType": error_type},
        )
    return _policy("anonymous", "Deny", method_arn, None)


def _policy(principal: str, effect: str, method_arn: str, context: dict[str, str] | None) -> dict[str, Any]:
    response: dict[str, Any] = {
        "principalId": principal,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": effect, "Resource": method_arn}],
        },
    }
    if context is not None:
        response["context"] = context
    return response
