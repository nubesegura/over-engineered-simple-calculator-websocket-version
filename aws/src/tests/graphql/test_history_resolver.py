from pathlib import Path
from typing import Any

import pytest
from jsrunner import run_js

SOURCE = Path(__file__).parents[2] / "graphql" / "resolvers" / "history.js"
SUB = "c1d2e3f4-aaaa-4bbb-8ccc-123456789abc"


ID = "id"


def history_ctx(token_use: Any = ID, **args: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {} if token_use is ... else {"token_use": token_use}
    return {"identity": {"sub": SUB, "claims": claims}, "args": args}


def test_id_token_queries_only_the_callers_partition() -> None:
    outcome = run_js(SOURCE, "request", history_ctx())

    assert outcome.refused is None
    assert outcome.result["query"]["expressionValues"] == {":userId": SUB}
    assert outcome.result["limit"] == 20


@pytest.mark.parametrize("token_use", ["access", "", None, 5, ...], ids=lambda v: repr(v))
def test_history_refuses_a_token_that_is_not_an_id_token(token_use: Any) -> None:
    outcome = run_js(SOURCE, "request", history_ctx(token_use=token_use))

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


@pytest.mark.parametrize("identity", [None, {}, {"sub": SUB}, {"sub": SUB, "claims": None}])
def test_history_refuses_a_caller_without_sub_or_claims(identity: dict[str, Any] | None) -> None:
    outcome = run_js(SOURCE, "request", {"identity": identity, "args": {}})

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


def test_limit_below_one_is_rejected() -> None:
    outcome = run_js(SOURCE, "request", history_ctx(limit=0))

    assert outcome.refused is not None
    assert outcome.refused["type"] == "BadRequest"


@pytest.mark.parametrize(("limit", "expected"), [(5, 5), (100, 100), (500, 100)])
def test_limit_is_capped_at_one_hundred(limit: int, expected: int) -> None:
    assert run_js(SOURCE, "request", history_ctx(limit=limit)).result["limit"] == expected


def since_query(since: str) -> Any:
    return run_js(SOURCE, "request", history_ctx(since=since))


@pytest.mark.parametrize("since", ["2026-01-01T00:00:00", "2026-01-01T00:00:00+01:00"])
def test_since_not_ending_in_z_is_rejected(since: str) -> None:
    outcome = since_query(since)

    assert outcome.refused is not None
    assert outcome.refused["type"] == "BadRequest"


def test_since_without_a_fraction_gets_milliseconds() -> None:
    query = since_query("2026-01-01T00:00:00Z").result["query"]

    assert query["expression"] == "userId = :userId AND sk > :since"
    assert query["expressionValues"][":since"] == "2026-01-01T00:00:00.000Z"


def test_since_with_a_fraction_is_kept() -> None:
    values = since_query("2026-01-01T00:00:00.123Z").result["query"]["expressionValues"]

    assert values[":since"] == "2026-01-01T00:00:00.123Z"


def test_without_since_the_query_has_no_sort_key_condition() -> None:
    query = run_js(SOURCE, "request", history_ctx()).result["query"]

    assert query["expression"] == "userId = :userId"
    assert ":since" not in query["expressionValues"]


def test_backend_error_is_masked_with_a_generic_internal_error() -> None:
    ctx = {"error": {"type": "DynamoDB:Boom", "message": "arn:aws:dynamodb:table/secret"}}

    outcome = run_js(SOURCE, "response", ctx)

    assert outcome.refused is not None
    assert outcome.refused["type"] == "InternalError"
    assert outcome.refused["message"] == "Internal error"


def test_backend_error_log_holds_the_type_and_never_the_message() -> None:
    ctx = {"error": {"type": "DynamoDB:Boom", "message": "arn:aws:dynamodb:table/secret"}}

    outcome = run_js(SOURCE, "response", ctx)

    assert outcome.logs == ("history backend error: DynamoDB:Boom",)


def test_response_defaults_the_optional_fields() -> None:
    item = {"txId": "t1", "a": "1", "b": "2", "op": "ADD", "status": "OK", "createdAt": "x"}

    result = run_js(SOURCE, "response", {"result": {"items": [item]}}).result

    assert result["items"] == [{**item, "result": None, "errorCode": None, "source": "single", "batchId": None}]
    assert "nextToken" not in result or result["nextToken"] is None


def test_response_keeps_the_stored_optional_fields_and_the_next_token() -> None:
    item = {
        "txId": "t1",
        "a": "1",
        "b": "0",
        "op": "DIVIDE",
        "status": "ERROR",
        "createdAt": "x",
        "result": "0",
        "errorCode": "DIVIDE_BY_ZERO",
        "source": "batch",
        "batchId": "b1",
    }

    result = run_js(SOURCE, "response", {"result": {"items": [item], "nextToken": "n"}}).result

    assert result == {"items": [item], "nextToken": "n"}


def test_response_without_items_is_an_empty_page() -> None:
    assert run_js(SOURCE, "response", {"result": {}}).result["items"] == []
