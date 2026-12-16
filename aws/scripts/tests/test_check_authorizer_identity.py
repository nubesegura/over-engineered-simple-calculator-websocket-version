"""Authorizer identity source check: both template modes, the refusals and the entry point, all offline."""

from __future__ import annotations

from typing import Any

import pytest
from botocore.exceptions import ClientError

import check_authorizer_identity
from check_authorizer_identity import (
    PROD_IDENTITY_SOURCE,
    AuthorizerIdentityError,
    api_id_from_url,
    check_identity_source,
)

API_ID = "abc123def4"
URL = f"wss://{API_ID}.execute-api.us-east-2.amazonaws.com/dev"


class FakeApiGateway:
    def __init__(self, *pages: list[dict[str, Any]], error: Exception | None = None) -> None:
        self.pages = list(pages)
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def get_authorizers(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        items = self.pages.pop(0)
        response: dict[str, Any] = {"Items": items}
        if self.pages:
            response["NextToken"] = f"t{len(self.pages)}"
        return response


def _authorizer(*sources: str) -> dict[str, Any]:
    item: dict[str, Any] = {"AuthorizerId": "a1", "Name": "x"}
    if sources:
        item["IdentitySource"] = list(sources)
    return item


def test_dev_with_query_token_expects_no_identity_source() -> None:
    client = FakeApiGateway([_authorizer()])
    check_identity_source(client, API_ID, accept_query="true")
    assert client.calls[0]["ApiId"] == API_ID


def test_an_identity_source_left_in_place_fails_the_query_mode() -> None:
    with pytest.raises(AuthorizerIdentityError, match="identity source"):
        check_identity_source(FakeApiGateway([_authorizer(PROD_IDENTITY_SOURCE)]), API_ID, accept_query="true")


def test_an_empty_list_counts_as_no_identity_source() -> None:
    check_identity_source(FakeApiGateway([{"AuthorizerId": "a1", "IdentitySource": []}]), API_ID, accept_query="true")


def test_prod_like_mode_expects_the_subprotocol_source_only() -> None:
    check_identity_source(FakeApiGateway([_authorizer(PROD_IDENTITY_SOURCE)]), API_ID, accept_query="false")


@pytest.mark.parametrize(
    "sources",
    [(), ("route.request.header.Authorization",), (PROD_IDENTITY_SOURCE, "route.request.querystring.token")],
)
def test_prod_like_mode_fails_on_any_other_source(sources: tuple[str, ...]) -> None:
    with pytest.raises(AuthorizerIdentityError):
        check_identity_source(FakeApiGateway([_authorizer(*sources)]), API_ID, accept_query="false")


@pytest.mark.parametrize("pages", [[[]], [[_authorizer(), _authorizer()]], [[_authorizer()], [_authorizer()]]])
def test_exactly_one_authorizer_is_expected(pages: list[list[dict[str, Any]]]) -> None:
    with pytest.raises(AuthorizerIdentityError, match="one authorizer"):
        check_identity_source(FakeApiGateway(*pages), API_ID, accept_query="true")


def test_the_pages_are_followed() -> None:
    client = FakeApiGateway([], [_authorizer()])
    check_identity_source(client, API_ID, accept_query="true")
    assert len(client.calls) == 2


def test_aws_errors_are_wrapped_without_the_message() -> None:
    error = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "arn:aws:iam::123456789012:x"}}, "Get")
    with pytest.raises(AuthorizerIdentityError) as caught:
        check_identity_source(FakeApiGateway(error=error), API_ID, accept_query="true")
    assert "AccessDeniedException" in str(caught.value)
    assert "123456789012" not in str(caught.value)


def test_an_unknown_accept_query_value_is_refused() -> None:
    with pytest.raises(AuthorizerIdentityError, match="ACCEPT_QUERY_TOKEN"):
        check_identity_source(FakeApiGateway([_authorizer()]), API_ID, accept_query="maybe")


def test_the_api_id_is_the_first_label_of_the_host() -> None:
    assert api_id_from_url(URL) == API_ID


@pytest.mark.parametrize("url", ["", "https://x.example.invalid", "wss://", "wss://bad_id.example/dev"])
def test_a_bad_url_is_refused(url: str) -> None:
    with pytest.raises(AuthorizerIdentityError):
        api_id_from_url(url)


ENV = {"WEBSOCKET_URL": URL, "ACCEPT_QUERY_TOKEN": "true", "AWS_REGION": "us-east-2"}


def test_main_passes_and_masks(capsys: pytest.CaptureFixture[str]) -> None:
    assert check_authorizer_identity.main(environ=ENV, client=FakeApiGateway([_authorizer()])) == 0
    out = capsys.readouterr().out
    assert "::add-mask::" + URL in out
    assert "matches" in out
    assert API_ID not in out.replace("::add-mask::" + URL, "")


def test_main_fails_on_a_mismatch(capsys: pytest.CaptureFixture[str]) -> None:
    client = FakeApiGateway([_authorizer(PROD_IDENTITY_SOURCE)])
    assert check_authorizer_identity.main(environ=ENV, client=client) == 1
    assert "identity source" in capsys.readouterr().out


def test_main_fails_on_a_missing_variable(capsys: pytest.CaptureFixture[str]) -> None:
    env = {k: v for k, v in ENV.items() if k != "AWS_REGION"}
    assert check_authorizer_identity.main(environ=env, client=FakeApiGateway()) == 1
    assert "AWS_REGION" in capsys.readouterr().out


def test_main_builds_the_client_when_not_injected(monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[str] = []

    def fake_client(service: str, _region: str) -> FakeApiGateway:
        built.append(service)
        return FakeApiGateway([_authorizer()])

    monkeypatch.setattr(check_authorizer_identity, "aws_client", fake_client)
    assert check_authorizer_identity.main(environ=ENV) == 0
    assert built == ["apigatewayv2"]
