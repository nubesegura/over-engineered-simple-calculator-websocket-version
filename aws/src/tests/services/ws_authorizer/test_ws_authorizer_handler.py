import base64
import hashlib
import hmac
import importlib.util
import io
import json
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from n12_rows import ROWS, Row

REGION = "us-east-2"
POOL_ID = "us-east-2_TestPool"
CLIENT_ID = "webclientid1234567890"
SECOND_CLIENT_ID = "cliclientid1234567890"
ALLOWED_CLIENT_IDS = f"{CLIENT_ID},{SECOND_CLIENT_ID}"
ISSUER = f"https://cognito-idp.{REGION}.amazonaws.com/{POOL_ID}"
KID = "test-key-1"
SUB = "c1d2e3f4-aaaa-4bbb-8ccc-123456789abc"
METHOD_ARN = "arn:aws:execute-api:us-east-2:000000000000:abc123/prod/$connect"
HANDLER_PATH = Path(__file__).parents[3] / "services" / "ws_authorizer" / "handler.py"


@dataclass
class FakeContext:
    function_name: str = "ws-authorizer"
    memory_limit_in_mb: int = 128
    invoked_function_arn: str = "arn:aws:lambda:us-east-2:000000000000:function:ws-authorizer"
    aws_request_id: str = "req-1"

    def get_remaining_time_in_millis(self) -> int:
        return 5000


@dataclass
class Keys:
    private: Any
    other_private: Any

    @property
    def jwks(self) -> dict[str, Any]:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private.public_key()))
        return {"keys": [{**jwk, "kid": KID, "use": "sig", "alg": "RS256"}]}

    @property
    def public_pem(self) -> bytes:
        pem: bytes = self.private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem


@pytest.fixture(scope="module")
def keys() -> Keys:
    return Keys(
        private=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        other_private=rsa.generate_private_key(public_exponent=65537, key_size=2048),
    )


@pytest.fixture
def log_stream() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def authorizer(monkeypatch: pytest.MonkeyPatch, keys: Keys, log_stream: io.StringIO) -> Iterator[ModuleType]:
    for name, value in {
        "AWS_REGION": REGION,
        "USER_POOL_ID": POOL_ID,
        "ALLOWED_CLIENT_IDS": ALLOWED_CLIENT_IDS,
        "POWERTOOLS_SERVICE_NAME": "ws-authorizer",
        "LOG_LEVEL": "INFO",
    }.items():
        monkeypatch.setenv(name, value)
    # Several services expose a module called `handler`; load this one by path under its own name.
    spec = importlib.util.spec_from_file_location("ws_authorizer_handler", HANDLER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.logger.registered_handler.setStream(log_stream)
    # The JWKS stub replaces only the network fetch; key lookup and signature checks are real.
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda self: keys.jwks)
    yield module
    sys.modules.pop(spec.name, None)


def make_token(private_key: Any, **overrides: Any) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "sub": SUB,
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "token_use": "id",
        "iat": now,
        "exp": now + 3600,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": KID})


def invoke(module: ModuleType, token: str | None, header: str = "Authorization") -> dict[str, Any]:
    headers = {} if token is None else {header: token}
    event = {"type": "REQUEST", "methodArn": METHOD_ARN, "headers": headers}
    return module.lambda_handler(event, FakeContext())  # type: ignore[no-any-return]


def effect(response: dict[str, Any]) -> str:
    return str(response["policyDocument"]["Statement"][0]["Effect"])


def test_valid_token_allows_with_context(authorizer: ModuleType, keys: Keys) -> None:
    response = invoke(authorizer, make_token(keys.private))

    assert effect(response) == "Allow"
    assert response["principalId"] == SUB[:8]
    assert response["context"] == {"sub": SUB, "subPrefix": SUB[:8]}
    statement = response["policyDocument"]["Statement"][0]
    assert statement["Action"] == "execute-api:Invoke"
    assert statement["Resource"] == METHOD_ARN


@pytest.mark.parametrize("prefix", ["Bearer ", "bearer "])
def test_bearer_prefix_and_lowercase_header_are_accepted(authorizer: ModuleType, keys: Keys, prefix: str) -> None:
    response = invoke(authorizer, prefix + make_token(keys.private), header="authorization")

    assert effect(response) == "Allow"


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"exp": int(time.time()) - 3600}, "expired"),
        ({"aud": "anotherclient123456789"}, "bad_audience"),
        ({"iss": f"https://cognito-idp.{REGION}.amazonaws.com/other-pool"}, "bad_issuer"),
        ({"token_use": "access"}, "bad_token_use"),
        ({"exp": None}, "invalid_token"),
        ({"sub": None}, "invalid_token"),
    ],
)
def test_invalid_claims_deny(
    authorizer: ModuleType, keys: Keys, overrides: dict[str, Any], reason: str, log_stream: Any
) -> None:
    response = invoke(authorizer, make_token(keys.private, **overrides))

    assert effect(response) == "Deny"
    assert response["principalId"] == "anonymous"
    assert "context" not in response
    assert json.loads(log_stream.getvalue().splitlines()[-1])["reason"] == reason


def test_token_signed_by_another_key_denies(authorizer: ModuleType, keys: Keys) -> None:
    assert effect(invoke(authorizer, make_token(keys.other_private))) == "Deny"


def test_unsigned_token_denies(authorizer: ModuleType) -> None:
    now = int(time.time())
    claims = {"sub": SUB, "iss": ISSUER, "aud": CLIENT_ID, "token_use": "id", "exp": now + 60}
    token = f"{b64(json.dumps({'alg': 'none', 'kid': KID, 'typ': 'JWT'}))}.{b64(json.dumps(claims))}."

    assert effect(invoke(authorizer, token)) == "Deny"


def b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).rstrip(b"=").decode()


def test_hs256_signed_with_the_public_key_denies(authorizer: ModuleType, keys: Keys) -> None:
    now = int(time.time())
    claims = {"sub": SUB, "iss": ISSUER, "aud": CLIENT_ID, "token_use": "id", "exp": now + 60}
    # PyJWT refuses to sign with a PEM key, so the attacker's token is assembled by hand.
    signing_input = f"{b64(json.dumps({'alg': 'HS256', 'kid': KID, 'typ': 'JWT'}))}.{b64(json.dumps(claims))}"
    signature = hmac.new(keys.public_pem, signing_input.encode(), hashlib.sha256).digest()
    forged = f"{signing_input}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"

    assert effect(invoke(authorizer, forged)) == "Deny"


@pytest.mark.parametrize("token", [None, "", "   ", "Bearer ", "not-a-jwt", "a.b.c"])
def test_missing_or_malformed_token_denies(authorizer: ModuleType, token: str | None) -> None:
    assert effect(invoke(authorizer, token)) == "Deny"


def test_event_without_headers_denies(authorizer: ModuleType) -> None:
    response = authorizer.lambda_handler({"methodArn": METHOD_ARN, "headers": None}, FakeContext())

    assert effect(response) == "Deny"


@pytest.mark.parametrize("variable", ["ALLOWED_CLIENT_IDS", "USER_POOL_ID"])
def test_missing_configuration_denies(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch, variable: str
) -> None:
    monkeypatch.setenv(variable, "")

    assert effect(invoke(authorizer, make_token(keys.private))) == "Deny"


def last_log(log_stream: io.StringIO) -> dict[str, Any]:
    entry: dict[str, Any] = json.loads(log_stream.getvalue().splitlines()[-1])
    return entry


@pytest.mark.parametrize(
    "failure",
    [TimeoutError("jwks endpoint unreachable"), jwt.PyJWKClientConnectionError("unreachable")],
)
def test_jwks_failure_denies_and_is_logged_as_an_error(
    authorizer: ModuleType,
    keys: Keys,
    monkeypatch: pytest.MonkeyPatch,
    log_stream: io.StringIO,
    failure: Exception,
) -> None:
    def broken(self: jwt.PyJWKClient) -> dict[str, Any]:
        raise failure

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", broken)
    token = make_token(keys.private)

    assert effect(invoke(authorizer, token)) == "Deny"
    entry = last_log(log_stream)
    assert entry["level"] == "ERROR"
    assert entry["reason"] == "jwks_unavailable"
    assert entry["errorType"] == type(failure).__name__
    assert token not in log_stream.getvalue()


def test_bad_token_is_not_logged_as_an_error(authorizer: ModuleType, keys: Keys, log_stream: io.StringIO) -> None:
    assert effect(invoke(authorizer, make_token(keys.other_private))) == "Deny"

    entry = last_log(log_stream)
    assert entry["level"] == "WARNING"
    assert entry["reason"] == "invalid_token"
    assert "errorType" not in entry


def test_unexpected_failure_denies_and_logs_the_exception_type(
    authorizer: ModuleType,
    keys: Keys,
    monkeypatch: pytest.MonkeyPatch,
    log_stream: io.StringIO,
) -> None:
    def explode(event: object) -> str:
        raise ValueError("secret-looking detail")

    monkeypatch.setattr(authorizer, "_authenticate", explode)

    assert effect(invoke(authorizer, make_token(keys.private))) == "Deny"
    entry = last_log(log_stream)
    assert entry["level"] == "ERROR"
    assert entry["reason"] == "error"
    assert entry["errorType"] == "ValueError"


def test_jwks_is_fetched_once_per_container(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []

    def counting(self: jwt.PyJWKClient) -> dict[str, Any]:
        calls.append(1)
        return keys.jwks

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", counting)

    for _ in range(3):
        assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"
    assert len(calls) == 1


def test_logs_decision_without_token_or_full_sub(authorizer: ModuleType, keys: Keys, log_stream: io.StringIO) -> None:
    token = make_token(keys.private)
    invoke(authorizer, token)
    invoke(authorizer, token + "tampered")

    output = log_stream.getvalue()
    assert token not in output
    assert SUB not in output
    decisions = [json.loads(line) for line in output.splitlines()]
    assert [d["decision"] for d in decisions] == ["Allow", "Deny"]
    assert decisions[0]["subPrefix"] == SUB[:8]


def query_event(token: str | list[str] | None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    event: dict[str, Any] = {"type": "REQUEST", "methodArn": METHOD_ARN, "headers": headers or {}}
    if token is not None:
        values = token if isinstance(token, list) else [token]
        event["queryStringParameters"] = {"token": values[-1]}
        event["multiValueQueryStringParameters"] = {"token": values}
    return event


def call(module: ModuleType, event: dict[str, Any]) -> dict[str, Any]:
    return module.lambda_handler(event, FakeContext())  # type: ignore[no-any-return]


@pytest.fixture
def query_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ACCEPT_QUERY_TOKEN", "true")


@pytest.mark.usefixtures("query_enabled")
def test_valid_token_in_the_query_allows(authorizer: ModuleType, keys: Keys) -> None:
    response = call(authorizer, query_event(make_token(keys.private)))

    assert effect(response) == "Allow"
    assert response["context"] == {"sub": SUB, "subPrefix": SUB[:8]}


@pytest.mark.usefixtures("query_enabled")
def test_header_wins_over_the_query(authorizer: ModuleType, keys: Keys) -> None:
    event = query_event("not-a-jwt", {"Authorization": make_token(keys.private)})

    assert effect(call(authorizer, event)) == "Allow"


@pytest.mark.usefixtures("query_enabled")
@pytest.mark.parametrize("header", ["", "   ", "Bearer ", "not-a-jwt"])
def test_invalid_or_empty_header_denies_without_trying_the_query(
    authorizer: ModuleType, keys: Keys, header: str
) -> None:
    event = query_event(make_token(keys.private), {"Authorization": header})

    assert effect(call(authorizer, event)) == "Deny"


@pytest.mark.parametrize("flag", [None, "false", "TRUE", ""])
def test_query_token_is_ignored_unless_enabled(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch, flag: str | None
) -> None:
    if flag is None:
        monkeypatch.delenv("ACCEPT_QUERY_TOKEN", raising=False)
    else:
        monkeypatch.setenv("ACCEPT_QUERY_TOKEN", flag)

    assert effect(call(authorizer, query_event(make_token(keys.private)))) == "Deny"


@pytest.mark.usefixtures("query_enabled")
def test_no_token_anywhere_denies(authorizer: ModuleType) -> None:
    assert effect(call(authorizer, query_event(None))) == "Deny"


@pytest.mark.usefixtures("query_enabled")
@pytest.mark.parametrize("token", ["", "   ", "Bearer "])
def test_empty_query_token_denies(authorizer: ModuleType, token: str) -> None:
    assert effect(call(authorizer, query_event(token))) == "Deny"


@pytest.mark.usefixtures("query_enabled")
def test_duplicated_query_token_denies_even_when_both_are_valid(authorizer: ModuleType, keys: Keys) -> None:
    token = make_token(keys.private)

    assert effect(call(authorizer, query_event([token, token]))) == "Deny"


@pytest.mark.usefixtures("query_enabled")
def test_oversized_query_token_denies_before_parsing(authorizer: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*args: object) -> None:
        raise AssertionError("the token must not be parsed")

    monkeypatch.setattr(authorizer.jwt, "decode", never)

    assert effect(call(authorizer, query_event("a" * 9000))) == "Deny"


@pytest.mark.usefixtures("query_enabled")
@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "another-client"},
        {"iss": f"https://cognito-idp.{REGION}.amazonaws.com/other-pool"},
        {"token_use": "access"},
        {"exp": int(time.time()) - 3600},
    ],
)
def test_query_token_gets_the_same_verification(authorizer: ModuleType, keys: Keys, overrides: dict[str, Any]) -> None:
    assert effect(call(authorizer, query_event(make_token(keys.private, **overrides)))) == "Deny"


@pytest.mark.usefixtures("query_enabled")
def test_token_never_reaches_any_log_record(authorizer: ModuleType, keys: Keys, log_stream: io.StringIO) -> None:
    good = make_token(keys.private)
    bad = make_token(keys.other_private)
    expired = make_token(keys.private, exp=int(time.time()) - 3600)

    for token in (good, bad, expired, "garbage-token-value"):
        call(authorizer, query_event(token))

    output = log_stream.getvalue()
    for token in (good, bad, expired, "garbage-token-value"):
        assert token not in output
    assert "queryStringParameters" not in output


def other_kid_token(keys: Keys) -> str:
    claims = {"sub": SUB, "iss": ISSUER, "aud": CLIENT_ID, "token_use": "id", "exp": 2**31}
    return jwt.encode(claims, keys.private, algorithm="RS256", headers={"kid": "unknown-kid"})


def test_unknown_kid_refetches_jwks_at_most_once_per_cooldown(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    clock = [1000.0]

    def counting(self: jwt.PyJWKClient) -> dict[str, Any]:
        calls.append(1)
        return keys.jwks

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", counting)
    monkeypatch.setattr(authorizer.time, "monotonic", lambda: clock[0])
    assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"
    assert len(calls) == 1

    for _ in range(5):
        assert effect(invoke(authorizer, other_kid_token(keys))) == "Deny"
    assert len(calls) == 1

    clock[0] += authorizer.JWKS_REFETCH_COOLDOWN_SECONDS + 1
    assert effect(invoke(authorizer, other_kid_token(keys))) == "Deny"
    assert len(calls) == 2
    assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"


def test_known_kid_is_still_allowed_during_the_cooldown_window(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(authorizer.time, "monotonic", lambda: 1000.0)
    assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"
    assert effect(invoke(authorizer, other_kid_token(keys))) == "Deny"

    assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"


def test_failed_first_fetch_does_not_start_the_cooldown(
    authorizer: ModuleType,
    keys: Keys,
    monkeypatch: pytest.MonkeyPatch,
    log_stream: io.StringIO,
) -> None:
    attempts: list[int] = []

    def flaky(self: jwt.PyJWKClient) -> dict[str, Any]:
        attempts.append(1)
        if len(attempts) == 1:
            raise TimeoutError("jwks endpoint unreachable")
        return keys.jwks

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", flaky)
    monkeypatch.setattr(authorizer.time, "monotonic", lambda: 1000.0)

    assert effect(invoke(authorizer, make_token(keys.private))) == "Deny"
    assert last_log(log_stream)["reason"] == "jwks_unavailable"
    assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"
    assert len(attempts) == 2


@pytest.mark.parametrize("sub", [12345, ""])
def test_missing_or_non_string_sub_denies(authorizer: ModuleType, keys: Keys, sub: object) -> None:
    assert effect(invoke(authorizer, make_token(keys.private, sub=sub))) == "Deny"


def test_other_headers_without_authorization_deny_with_missing_token(
    authorizer: ModuleType, log_stream: io.StringIO
) -> None:
    event = {"methodArn": METHOD_ARN, "headers": {"Host": "example.com"}}

    assert effect(call(authorizer, event)) == "Deny"
    assert last_log(log_stream)["reason"] == "missing_token"


@pytest.mark.usefixtures("query_enabled")
@pytest.mark.parametrize(
    ("token", "reason"),
    [("", "missing_token"), ("a" * 9000, "token_too_large"), (None, "missing_token")],
    ids=["empty", "oversized", "absent"],
)
def test_query_rejections_have_precise_reasons(
    authorizer: ModuleType, log_stream: io.StringIO, token: str | None, reason: str
) -> None:
    assert effect(call(authorizer, query_event(token))) == "Deny"
    assert last_log(log_stream)["reason"] == reason


@pytest.mark.usefixtures("query_enabled")
def test_single_value_query_without_the_multi_value_form_is_accepted(authorizer: ModuleType, keys: Keys) -> None:
    event = query_event(None)
    event["queryStringParameters"] = {"token": make_token(keys.private)}

    assert effect(call(authorizer, event)) == "Allow"


def test_second_allowed_client_is_accepted(authorizer: ModuleType, keys: Keys) -> None:
    response = invoke(authorizer, make_token(keys.private, aud=SECOND_CLIENT_ID))

    assert effect(response) == "Allow"


@pytest.mark.parametrize(
    "audience",
    [
        "thirdclientid1234567890",
        CLIENT_ID + "x",
        "x" + CLIENT_ID,
        CLIENT_ID[2:-2],
        f"{CLIENT_ID}|{SECOND_CLIENT_ID}",
        f"{CLIENT_ID},{SECOND_CLIENT_ID}",
        CLIENT_ID + "\n",
        CLIENT_ID + " ",
        " " + CLIENT_ID,
        CLIENT_ID.upper(),
        "",
    ],
    ids=[
        "third_client",
        "suffix",
        "prefix",
        "substring",
        "literal_pipe",
        "literal_comma",
        "trailing_newline",
        "trailing_space",
        "leading_space",
        "uppercase",
        "empty",
    ],
)
def test_audience_must_be_an_exact_allowed_id(
    authorizer: ModuleType, keys: Keys, audience: str, log_stream: io.StringIO
) -> None:
    response = invoke(authorizer, make_token(keys.private, aud=audience))

    assert effect(response) == "Deny"
    assert last_log(log_stream)["reason"] in {"bad_audience", "invalid_token"}


@pytest.mark.parametrize("audience", [[CLIENT_ID], [CLIENT_ID, SECOND_CLIENT_ID]], ids=["one", "two"])
def test_audience_list_is_refused(
    authorizer: ModuleType, keys: Keys, audience: list[str], log_stream: io.StringIO
) -> None:
    response = invoke(authorizer, make_token(keys.private, aud=audience))

    assert effect(response) == "Deny"
    assert last_log(log_stream)["reason"] == "bad_audience"


@pytest.mark.parametrize("configured", [f" {CLIENT_ID} , {SECOND_CLIENT_ID},", f"{CLIENT_ID},,"])
def test_configured_ids_are_trimmed_and_empty_entries_dropped(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch, configured: str
) -> None:
    monkeypatch.setenv("ALLOWED_CLIENT_IDS", configured)

    assert effect(invoke(authorizer, make_token(keys.private))) == "Allow"
    assert effect(invoke(authorizer, make_token(keys.private, aud=""))) == "Deny"


def test_only_commas_in_the_configuration_denies(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch, log_stream: io.StringIO
) -> None:
    monkeypatch.setenv("ALLOWED_CLIENT_IDS", " , ,")

    assert effect(invoke(authorizer, make_token(keys.private, aud=""))) == "Deny"
    assert last_log(log_stream)["reason"] == "misconfigured"


def test_legacy_single_client_variable_is_ignored(
    authorizer: ModuleType, keys: Keys, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ALLOWED_CLIENT_IDS")
    monkeypatch.setenv("APP_CLIENT_ID", CLIENT_ID)

    assert effect(invoke(authorizer, make_token(keys.private))) == "Deny"


def test_token_of_another_pool_with_an_allowed_client_denies(
    authorizer: ModuleType, keys: Keys, log_stream: io.StringIO
) -> None:
    other_issuer = f"https://cognito-idp.{REGION}.amazonaws.com/us-east-2_Other"

    assert effect(invoke(authorizer, make_token(keys.private, iss=other_issuer))) == "Deny"
    assert last_log(log_stream)["reason"] == "bad_issuer"
    assert effect(invoke(authorizer, make_token(keys.other_private))) == "Deny"


@pytest.mark.parametrize("token", ["Bearer", "bearer", "Bearer  ", "x" * 8193, "Bearer " + "x" * 8200])
def test_bearer_only_and_oversized_headers_deny(authorizer: ModuleType, token: str) -> None:
    assert effect(invoke(authorizer, token)) == "Deny"


def test_unknown_kid_denies(authorizer: ModuleType, keys: Keys) -> None:
    now = int(time.time())
    claims = {"sub": SUB, "iss": ISSUER, "aud": CLIENT_ID, "token_use": "id", "exp": now + 60}
    token = jwt.encode(claims, keys.private, algorithm="RS256", headers={"kid": "unknown"})

    assert effect(invoke(authorizer, token)) == "Deny"


def test_principal_id_never_carries_the_full_sub(authorizer: ModuleType, keys: Keys) -> None:
    response = invoke(authorizer, make_token(keys.private))

    assert response["principalId"] == SUB[:8]
    assert response["context"]["sub"] == SUB


def subprotocol_event(value: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    return {"type": "REQUEST", "methodArn": METHOD_ARN, "headers": {"Sec-WebSocket-Protocol": value, **(headers or {})}}


@pytest.mark.parametrize("row", ROWS, ids=[row.case for row in ROWS])
def test_n12_rows_through_the_authorizer(authorizer: ModuleType, log_stream: io.StringIO, row: Row) -> None:
    response = call(authorizer, subprotocol_event(row.value))

    assert effect(response) == "Deny"  # the shape rows carry a made-up token: only the verdict is under test
    reason = last_log(log_stream)["reason"]
    if row.verdict == "ok":
        assert reason in {"invalid_token", "token_too_large"}
    else:
        assert reason == row.verdict


def test_valid_token_in_the_subprotocol_allows(authorizer: ModuleType, keys: Keys) -> None:
    response = call(authorizer, subprotocol_event(f"oecalc.v1, token.{make_token(keys.private)}"))

    assert effect(response) == "Allow"
    assert response["context"] == {"sub": SUB, "subPrefix": SUB[:8]}


def test_subprotocol_header_name_is_case_insensitive(authorizer: ModuleType, keys: Keys) -> None:
    event = {
        "methodArn": METHOD_ARN,
        "headers": {"sec-websocket-protocol": f"oecalc.v1, token.{make_token(keys.private)}"},
    }

    assert effect(call(authorizer, event)) == "Allow"


@pytest.mark.parametrize(
    "overrides", [{"aud": "another-client"}, {"token_use": "access"}, {"exp": int(time.time()) - 3600}]
)
def test_subprotocol_token_gets_the_same_verification(
    authorizer: ModuleType, keys: Keys, overrides: dict[str, Any]
) -> None:
    token = make_token(keys.private, **overrides)

    assert effect(call(authorizer, subprotocol_event(f"oecalc.v1, token.{token}"))) == "Deny"


def test_header_decides_alone_over_a_valid_subprotocol(
    authorizer: ModuleType, keys: Keys, log_stream: io.StringIO
) -> None:
    good = make_token(keys.private)
    event = subprotocol_event(f"oecalc.v1, token.{good}", {"Authorization": "not-a-jwt"})

    assert effect(call(authorizer, event)) == "Deny"
    assert last_log(log_stream)["reason"] == "invalid_token"


def test_valid_header_wins_over_a_malformed_subprotocol(authorizer: ModuleType, keys: Keys) -> None:
    event = subprotocol_event("chat", {"Authorization": make_token(keys.private)})

    assert effect(call(authorizer, event)) == "Allow"


@pytest.mark.usefixtures("query_enabled")
@pytest.mark.parametrize("value", ["chat", "oecalc.v1", "oecalc.v1, token.", "oecalc.v1, token.a, token.b"])
def test_subprotocol_decides_alone_over_a_valid_query_token(
    authorizer: ModuleType, keys: Keys, log_stream: io.StringIO, value: str
) -> None:
    event = query_event(make_token(keys.private), {"Sec-WebSocket-Protocol": value})

    assert effect(call(authorizer, event)) == "Deny"
    assert last_log(log_stream)["reason"] in {"bad_subprotocol", "missing_token"}


@pytest.mark.usefixtures("query_enabled")
def test_query_is_used_only_when_no_subprotocol_is_present(authorizer: ModuleType, keys: Keys) -> None:
    assert effect(call(authorizer, query_event(make_token(keys.private)))) == "Allow"


def test_query_is_ignored_for_the_subprotocol_path_in_prod(authorizer: ModuleType, keys: Keys) -> None:
    event = query_event(make_token(keys.private), {"Sec-WebSocket-Protocol": "oecalc.v1"})

    assert effect(call(authorizer, event)) == "Deny"


@pytest.mark.parametrize("valid_shape_token", ["a.b.c", "x" * 50])
def test_valid_shape_with_a_junk_token_has_the_header_reason(
    authorizer: ModuleType, log_stream: io.StringIO, valid_shape_token: str
) -> None:
    call(authorizer, subprotocol_event(f"oecalc.v1, token.{valid_shape_token}"))
    subprotocol_reason = last_log(log_stream)["reason"]
    call(authorizer, {"methodArn": METHOD_ARN, "headers": {"Authorization": valid_shape_token}})

    assert last_log(log_stream)["reason"] == subprotocol_reason == "invalid_token"


def test_the_authorizer_never_reads_the_header_by_name() -> None:
    source = HANDLER_PATH.read_text(encoding="utf-8").lower()

    assert "sec-websocket-protocol" not in source
    assert "log_event=true" not in source


CANARY = "canary.token-value.9f3a"


@pytest.fixture(params=[None, "true"], ids=["default", "event_logging_requested"])
def debug_requested(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Debug level and the Powertools event-logging switch: what an operator could turn on in the console.

    Requested before the `authorizer` fixture so the module is imported with these variables set.
    """
    monkeypatch.setenv("ACCEPT_QUERY_TOKEN", "true")
    if request.param is not None:
        monkeypatch.setenv("POWERTOOLS_LOGGER_LOG_EVENT", request.param)


@pytest.mark.usefixtures("debug_requested")
def test_a_canary_token_reaches_no_log_output_with_debug_requested(
    authorizer: ModuleType,
    keys: Keys,
    log_stream: io.StringIO,
    capfd: pytest.CaptureFixture[str],
) -> None:
    authorizer.logger.setLevel("DEBUG")
    tokens = [CANARY, make_token(keys.private, exp=int(time.time()) - 3600)]
    for token in tokens:
        events = [
            subprotocol_event(f"oecalc.v1, token.{token}"),
            subprotocol_event(f"oecalc.v1, token.{token}, chat"),
            subprotocol_event(f"token.{token}"),
            {"methodArn": METHOD_ARN, "headers": {"Authorization": token}},
            query_event(token),
        ]
        for event in events:
            call(authorizer, event)

    captured = capfd.readouterr()
    assert log_stream.getvalue()
    for output in (log_stream.getvalue(), captured.out, captured.err):
        for token in tokens:
            assert token not in output
        assert "Sec-WebSocket-Protocol" not in output
