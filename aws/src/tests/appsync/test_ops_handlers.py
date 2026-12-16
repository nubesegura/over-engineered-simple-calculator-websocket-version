from pathlib import Path
from typing import Any

import pytest
from jsrunner import run_js

SOURCE = Path(__file__).parents[2] / "appsync" / "events" / "ops_handlers.js"
ID_TOKEN = {"token_use": "id", "sub": "c1d2e3f4-aaaa-4bbb-8ccc-123456789abc"}


def subscribe_ctx(
    claims: dict[str, Any] | None = None,
    groups: Any = ("ops",),
    path: str = "/ops/alerts",
    identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if identity is None:
        identity = {"claims": ID_TOKEN if claims is None else claims}
        if groups is not None:
            identity["groups"] = list(groups)
    return {"identity": identity, "info": {"channel": {"path": path}}}


def test_ops_member_with_an_id_token_subscribes_to_the_ops_namespace() -> None:
    outcome = run_js(SOURCE, "onSubscribe", subscribe_ctx())

    assert outcome.refused is None


def test_ops_member_subscribes_to_the_namespace_root() -> None:
    assert run_js(SOURCE, "onSubscribe", subscribe_ctx(path="/ops")).refused is None


@pytest.mark.parametrize("token_use", ["access", "", None, 5])
def test_subscribe_refuses_a_token_that_is_not_an_id_token(token_use: Any) -> None:
    claims = {"token_use": token_use}

    outcome = run_js(SOURCE, "onSubscribe", subscribe_ctx(claims=claims))

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


def test_subscribe_refuses_a_member_of_other_groups_only() -> None:
    outcome = run_js(SOURCE, "onSubscribe", subscribe_ctx(groups=["admins", "opsx", "OPS"]))

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


@pytest.mark.parametrize("groups", [None, [], "ops"], ids=["missing", "empty", "string"])
def test_subscribe_fails_closed_when_groups_are_missing_or_malformed(groups: Any) -> None:
    ctx = subscribe_ctx()
    if groups is None:
        del ctx["identity"]["groups"]
    else:
        ctx["identity"]["groups"] = groups

    outcome = run_js(SOURCE, "onSubscribe", ctx)

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


@pytest.mark.parametrize(
    "path",
    [
        "/history/c1d2e3f4-aaaa-4bbb-8ccc-123456789abc",
        "/opsx/alerts",
        "/history/ops",
        "/",
        "",
        "ops",
    ],
)
def test_subscribe_refuses_every_channel_outside_the_ops_namespace(path: str) -> None:
    outcome = run_js(SOURCE, "onSubscribe", subscribe_ctx(path=path))

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


def test_subscribe_refuses_a_request_without_channel_info() -> None:
    ctx = subscribe_ctx()
    del ctx["info"]

    outcome = run_js(SOURCE, "onSubscribe", ctx)

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


@pytest.mark.parametrize("identity", [None, {}, {"groups": ["ops"]}, {"claims": None}])
def test_subscribe_refuses_a_caller_without_cognito_claims(identity: dict[str, Any] | None) -> None:
    ctx = {"identity": identity, "info": {"channel": {"path": "/ops/alerts"}}}

    outcome = run_js(SOURCE, "onSubscribe", ctx)

    assert outcome.refused is not None
    assert outcome.refused["kind"] == "unauthorized"


@pytest.mark.parametrize(
    "identity",
    [
        {"claims": ID_TOKEN, "groups": ["ops"], "sub": "c1d2e3f4"},
        {"claims": {"token_use": "access"}, "groups": ["ops"]},
        {"claims": ID_TOKEN},
        {"accountId": "000000000000", "userArn": "arn:aws:iam::000000000000:role/x"},
        {"claims": ID_TOKEN, "userArn": "arn:aws:iam::000000000000:role/x"},
        None,
    ],
    ids=["id_token", "access_token", "no_group", "iam", "cognito_with_arn", "anonymous"],
)
def test_publish_refuses_every_cognito_identity_and_anything_but_iam(
    identity: dict[str, Any] | None,
) -> None:
    outcome = run_js(SOURCE, "onPublish", {"identity": identity, "events": [{"id": "1"}]})

    if identity is not None and "userArn" in identity and "claims" not in identity:
        assert outcome.refused is None
        assert outcome.result == [{"id": "1"}]
    else:
        assert outcome.refused is not None
        assert outcome.refused["kind"] == "unauthorized"


def test_handler_source_holds_no_ids() -> None:
    text = SOURCE.read_text(encoding="utf-8")

    assert "us-east-" not in text
    assert "arn:" not in text
