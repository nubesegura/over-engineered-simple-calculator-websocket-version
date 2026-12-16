import json
from typing import Any, cast

import pytest
import requests

from calc_cli.common.config import CliError
from calc_cli.common.graphql import RequestsTransport
from tests.conftest import ID_TOKEN, NOW, Env

TX_ID = "0b8f9b0e-3c51-4f5e-9d3a-6a1f0f3f2a10"


def calculation(**overrides: Any) -> dict[str, Any]:
    item = {
        "txId": TX_ID,
        "a": 10.0,
        "b": 2.0,
        "op": "DIVIDE",
        "result": 5.0,
        "status": "OK",
        "errorCode": None,
        "source": "cli",
        "createdAt": "2026-10-06T10:00:00.000Z",
    }
    return item | overrides


def respond_calculate(env: Env, **overrides: Any) -> None:
    env.transport.responder = lambda payload: {"data": {"calculate": calculation(**overrides)}}


def test_compute_prints_result_and_tx_id(env: Env) -> None:
    env.configure_and_login()
    respond_calculate(env)

    result = env.invoke("compute", "10 / 2")

    assert result.exit_code == 0
    assert result.output.splitlines()[0] == "5"
    assert f"txId: {TX_ID}" in result.output
    request = env.transport.requests[0]
    assert request["headers"]["Authorization"] == ID_TOKEN
    assert request["payload"]["variables"]["input"]["op"] == "DIVIDE"
    assert request["payload"]["variables"]["input"]["a"] == 10.0


def test_compute_business_error_exits_2(env: Env) -> None:
    env.configure_and_login()
    respond_calculate(env, result=None, status="ERROR", errorCode="DIVIDE_BY_ZERO", b=0.0)

    result = env.invoke("compute", "8 / 0")

    assert result.exit_code == 2
    assert "DIVIDE_BY_ZERO" in result.output


def test_compute_invalid_expression_exits_1_with_hint(env: Env) -> None:
    env.configure_and_login()

    result = env.invoke("compute", "8 ^ 2")

    assert result.exit_code == 1
    assert "unknown operator" in result.output
    assert env.transport.requests == []


@pytest.mark.parametrize("expression", ["1e200 + 1", "1 * 1e-200", "1" + "0" * 40 + " - 1"])
def test_compute_rejects_operands_the_service_cannot_store_without_a_request(
    env: Env, expression: str
) -> None:
    env.configure_and_login()

    result = env.invoke("compute", expression)

    assert result.exit_code == 1
    assert "out of range" in result.output or "too many digits" in result.output
    assert env.transport.requests == []


def test_compute_reuses_given_tx_id(env: Env) -> None:
    env.configure_and_login()
    respond_calculate(env)

    env.invoke("compute", "10 / 2", "--tx-id", TX_ID)

    assert env.transport.requests[0]["payload"]["variables"]["input"]["txId"] == TX_ID


def test_compute_generates_valid_tx_id_by_default(env: Env) -> None:
    env.configure_and_login()
    respond_calculate(env)

    env.invoke("compute", "10 / 2")

    sent = env.transport.requests[0]["payload"]["variables"]["input"]["txId"]
    assert len(sent) == 36


def test_compute_rejects_malformed_tx_id(env: Env) -> None:
    env.configure_and_login()

    result = env.invoke("compute", "10 / 2", "--tx-id", "not-a-uuid")

    assert result.exit_code == 1
    assert env.transport.requests == []


def test_compute_graphql_errors_exit_1(env: Env) -> None:
    env.configure_and_login()
    env.transport.responder = lambda payload: {"errors": [{"message": "Unauthorized"}]}

    result = env.invoke("compute", "10 / 2")

    assert result.exit_code == 1
    assert "Unauthorized" in result.output


def test_compute_refreshes_expired_tokens(env: Env) -> None:
    env.configure_and_login()
    respond_calculate(env)
    env.clock[0] = NOW + 3600

    result = env.invoke("compute", "10 / 2")

    assert result.exit_code == 0
    assert env.cognito.calls[-1]["AuthFlow"] == "REFRESH_TOKEN_AUTH"
    stored = json.loads(env.home.tokens_path.read_text())
    assert stored["refresh_token"] == "refresh-token-value"
    assert stored["expires_at"] == NOW + 3600 + 3600


def test_compute_fails_when_refresh_is_rejected(env: Env) -> None:
    env.configure_and_login()
    env.clock[0] = NOW + 3600
    env.cognito.fail = True

    result = env.invoke("compute", "10 / 2")

    assert result.exit_code == 1
    assert "calc login" in result.output


def test_verbose_redacts_tokens_and_shows_correlation_id(env: Env) -> None:
    env.configure_and_login()
    respond_calculate(env)

    result = env.invoke("compute", "10 / 2", "--verbose")

    assert result.exit_code == 0
    assert "correlationId:" in result.output
    assert "<redacted>" in result.output
    assert ID_TOKEN not in result.output
    assert "refresh-token-value" not in result.output
    assert "c2lnbmF0dXJl" not in result.output
    sent = env.transport.requests[0]["headers"]["x-correlation-id"]
    assert sent in result.output


def test_history_newest_first_with_last(env: Env) -> None:
    env.configure_and_login()
    items = [
        calculation(createdAt="2026-10-06T09:00:00.000Z", a=1.0, b=1.0, op="ADD", result=2.0),
        calculation(
            createdAt="2026-10-06T11:00:00.000Z",
            a=8.0,
            b=0.0,
            status="ERROR",
            result=None,
            errorCode="DIVIDE_BY_ZERO",
        ),
        calculation(createdAt="2026-10-06T10:00:00.000Z", a=3.0, b=2.5, op="MULTIPLY", result=7.5),
    ]
    env.transport.responder = lambda payload: {"data": {"history": {"items": items}}}

    result = env.invoke("history", "--last", "3", "--since", "2026-10-06T00:00:00Z")

    assert result.exit_code == 0
    assert env.transport.requests[0]["payload"]["variables"] == {
        "limit": 3,
        "since": "2026-10-06T00:00:00Z",
    }
    out = result.output
    assert out.index("DIVIDE_BY_ZERO") < out.index("7.5") < out.index("1 + 1")


def test_history_rejects_invalid_since(env: Env) -> None:
    env.configure_and_login()

    result = env.invoke("history", "--since", "yesterday")

    assert result.exit_code == 1
    assert "ISO 8601" in result.output


class FakeResponse:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self.body = body

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise requests.HTTPError(f"status {self.status}")

    def json(self) -> Any:
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


@pytest.mark.parametrize(
    "outcome",
    [
        requests.ConnectionError("down"),
        FakeResponse(502, {}),
        FakeResponse(200, ValueError("not json")),
    ],
    ids=["connection-error", "http-error", "invalid-json"],
)
def test_requests_transport_maps_failures_to_a_cli_error(
    monkeypatch: pytest.MonkeyPatch, outcome: Any
) -> None:
    def fake_post(*args: Any, **kwargs: Any) -> FakeResponse:
        if isinstance(outcome, Exception):
            raise outcome
        return cast(FakeResponse, outcome)

    monkeypatch.setattr(requests, "post", fake_post)

    with pytest.raises(CliError, match="unreachable or returned an invalid response"):
        RequestsTransport().post("https://example.invalid/graphql", {}, {})


def test_requests_transport_returns_the_decoded_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(requests, "post", lambda *a, **k: FakeResponse(200, {"data": {"ok": 1}}))

    assert RequestsTransport().post("https://example.invalid/graphql", {}, {}) == {
        "data": {"ok": 1}
    }
