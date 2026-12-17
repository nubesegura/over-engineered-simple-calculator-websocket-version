"""Prod-like N7 check: guards, verdicts, the Logs Insights reader and the entry point, all offline."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest
from botocore.exceptions import ClientError

import prod_like_check
from prod_like_check import (
    InsightsReader,
    ProdLikeCheckError,
    parse_records,
    run_check,
)
from smoke_test import TransportError, UpgradeResponse

URL = "wss://wss.example.invalid/dev"
GROUP = "/aws/apigateway/example-access"
REFUSED: Mapping[str, str] = {"routeKey": "$connect", "status": "401", "authorizeStatus": "-"}
DENIED: Mapping[str, str] = {"routeKey": "$connect", "status": "403", "authorizeStatus": "403"}
AUTHORIZER_RAN: Mapping[str, str] = {"routeKey": "$connect", "status": "401", "authorizeStatus": "401"}
ACCEPTED: Mapping[str, str] = {"routeKey": "$connect", "status": "200", "authorizeStatus": "200"}


class FakeReader:
    def __init__(self, *batches: list[Mapping[str, str]]) -> None:
        self.batches = list(batches)
        self.calls: list[tuple[str, float, float]] = []

    def connect_records(self, log_group: str, since: float, until: float) -> list[Mapping[str, str]]:
        self.calls.append((log_group, since, until))
        return self.batches.pop(0) if self.batches else []


def _run(
    reader: FakeReader,
    *,
    status: int = 401,
    environment: str = "dev",
    accept_query: str = "false",
    url: str = URL,
    group: str = GROUP,
    tries: int = 3,
    request_id: str | None = None,
) -> int:
    sleeps: list[float] = []
    ticks = iter(range(100, 1000))
    return run_check(
        url,
        group,
        environment=environment,
        accept_query=accept_query,
        probe=lambda _url: UpgradeResponse(status, request_id),
        reader=reader,
        clock=lambda: float(next(ticks)),
        sleep=sleeps.append,
        tries=tries,
        interval=1.0,
    )


def test_passes_when_401_and_empty_authorize_status() -> None:
    assert _run(FakeReader([REFUSED])) == 1


def test_polls_until_the_record_arrives() -> None:
    reader = FakeReader([], [], [REFUSED])
    assert _run(reader) == 3
    assert all(call[0] == GROUP for call in reader.calls)
    assert reader.calls[0][1] < reader.calls[0][2]


@pytest.mark.parametrize("empty", ["", "-", None])
def test_empty_authorize_status_spellings(empty: str | None) -> None:
    record = {"routeKey": "$connect", "status": "401"}
    if empty is not None:
        record["authorizeStatus"] = empty
    assert _run(FakeReader([record])) == 1


def test_refuses_prod() -> None:
    reader = FakeReader([REFUSED])
    with pytest.raises(ProdLikeCheckError, match="prod"):
        _run(reader, environment="prod")
    assert reader.calls == []


@pytest.mark.parametrize("environment", ["", "PROD", "Prod", "staging"])
def test_only_dev_runs(environment: str) -> None:
    with pytest.raises(ProdLikeCheckError):
        _run(FakeReader([REFUSED]), environment=environment)


def test_requires_prod_like_parameter() -> None:
    with pytest.raises(ProdLikeCheckError, match="AcceptQueryToken"):
        _run(FakeReader([REFUSED]), accept_query="true")


@pytest.mark.parametrize("status", [403, 200, 101])
def test_wrong_upgrade_status_fails(status: int) -> None:
    with pytest.raises(ProdLikeCheckError, match=str(status)):
        _run(FakeReader([REFUSED]), status=status)


def test_authorizer_that_ran_for_a_401_fails() -> None:
    with pytest.raises(ProdLikeCheckError, match="authorizer"):
        _run(FakeReader([AUTHORIZER_RAN, REFUSED]))


@pytest.mark.parametrize("other", [DENIED, ACCEPTED])
def test_a_concurrent_legitimate_connection_cannot_fail_the_check(other: Mapping[str, str]) -> None:
    assert _run(FakeReader([other, REFUSED])) == 1


def test_the_window_starts_before_the_probe_by_a_clock_margin() -> None:
    reader = FakeReader([REFUSED])
    _run(reader)
    # The fake clock answers 100 when the probe starts.
    assert reader.calls[0][1] == 100 - prod_like_check.CLOCK_MARGIN_SECONDS


def test_records_of_other_requests_are_ignored_when_the_log_has_the_request_id() -> None:
    other = {**AUTHORIZER_RAN, "requestId": "other"}
    mine = {**REFUSED, "requestId": "mine"}
    assert _run(FakeReader([other, mine]), request_id="mine") == 1


def test_a_record_of_another_request_does_not_satisfy_the_check() -> None:
    other = {**REFUSED, "requestId": "other"}
    with pytest.raises(ProdLikeCheckError, match="no access log record"):
        _run(FakeReader([other]), request_id="mine", tries=1)


def test_the_authorizer_running_for_my_request_fails() -> None:
    mine = {**AUTHORIZER_RAN, "requestId": "mine"}
    with pytest.raises(ProdLikeCheckError, match="authorizer"):
        _run(FakeReader([mine]), request_id="mine")


def test_records_without_a_request_id_field_fall_back_to_the_status_rule() -> None:
    assert _run(FakeReader([REFUSED]), request_id="mine") == 1


def test_missing_record_fails_after_bounded_tries() -> None:
    reader = FakeReader()
    with pytest.raises(ProdLikeCheckError, match="no access log record"):
        _run(reader, tries=4)
    assert len(reader.calls) == 4


def test_other_routes_are_ignored() -> None:
    other = {"routeKey": "calculate", "status": "401", "authorizeStatus": "-"}
    with pytest.raises(ProdLikeCheckError):
        _run(FakeReader([other]), tries=1)


@pytest.mark.parametrize(("url", "group"), [("", GROUP), ("https://x.invalid", GROUP), (URL, "")])
def test_input_validation(url: str, group: str) -> None:
    with pytest.raises(ProdLikeCheckError):
        _run(FakeReader([REFUSED]), url=url, group=group)


def test_transport_failure_fails_without_url() -> None:
    def probe(_url: str) -> UpgradeResponse:
        raise TransportError("TimeoutError")

    with pytest.raises(ProdLikeCheckError) as caught:
        run_check(
            URL, GROUP, environment="dev", accept_query="false", probe=probe, reader=FakeReader(),
            clock=lambda: 1.0, sleep=lambda _s: None, tries=1, interval=0.0,
        )  # fmt: skip
    assert "example.invalid" not in str(caught.value)


def test_tries_must_be_positive() -> None:
    with pytest.raises(ProdLikeCheckError, match="tries"):
        _run(FakeReader(), tries=0)


def test_parse_records() -> None:
    rows = [
        [
            {"field": "routeKey", "value": "$connect"},
            {"field": "@ptr", "value": "x"},
            {"field": "status", "value": "401"},
        ]
    ]
    assert parse_records(rows) == [{"routeKey": "$connect", "status": "401"}]


class FakeLogs:
    def __init__(self, statuses: list[str], error: Exception | None = None) -> None:
        self.statuses = statuses
        self.error = error
        self.started: dict[str, Any] = {}

    def start_query(self, **kwargs: Any) -> dict[str, str]:
        if self.error:
            raise self.error
        self.started = kwargs
        return {"queryId": "q-1"}

    def get_query_results(self, queryId: str) -> dict[str, Any]:  # noqa: N803
        assert queryId == "q-1"
        status = self.statuses.pop(0)
        results = [[{"field": "routeKey", "value": "$connect"}, {"field": "status", "value": "401"}]]
        return {"status": status, "results": results if status == "Complete" else []}


def test_reader_runs_insights_query() -> None:
    logs = FakeLogs(["Running", "Complete"])
    reader = InsightsReader(logs, sleep=lambda _s: None)
    assert reader.connect_records(GROUP, 100.7, 200.2) == [{"routeKey": "$connect", "status": "401"}]
    assert logs.started["logGroupName"] == GROUP
    assert logs.started["startTime"] == 100
    assert logs.started["endTime"] == 201
    assert "$connect" in logs.started["queryString"]
    assert "requestId" in logs.started["queryString"]


def test_reader_fails_when_query_never_completes() -> None:
    logs = FakeLogs(["Running"] * 50)
    with pytest.raises(ProdLikeCheckError, match="did not complete"):
        InsightsReader(logs, sleep=lambda _s: None).connect_records(GROUP, 1, 2)


def test_reader_failed_query_status() -> None:
    with pytest.raises(ProdLikeCheckError, match="Failed"):
        InsightsReader(FakeLogs(["Failed"]), sleep=lambda _s: None).connect_records(GROUP, 1, 2)


def test_reader_wraps_aws_errors() -> None:
    error = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "arn:aws:iam::123456789012:x"}}, "StartQuery"
    )
    with pytest.raises(ProdLikeCheckError) as caught:
        InsightsReader(FakeLogs([], error), sleep=lambda _s: None).connect_records(GROUP, 1, 2)
    assert "AccessDeniedException" in str(caught.value)
    assert "123456789012" not in str(caught.value)


ENV = {
    "WEBSOCKET_URL": URL,
    "ACCESS_LOG_GROUP": GROUP,
    "ENVIRONMENT_TYPE": "dev",
    "ACCEPT_QUERY_TOKEN": "false",
    "AWS_REGION": "us-east-2",
}


def test_main_passes_and_masks(capsys: pytest.CaptureFixture[str]) -> None:
    code = prod_like_check.main(
        [], environ=ENV, probe=lambda _u: UpgradeResponse(401, None), reader=FakeReader([REFUSED])
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "::add-mask::" + URL in out
    assert "passed" in out


def test_main_fails_on_missing_variable(capsys: pytest.CaptureFixture[str]) -> None:
    env = {k: v for k, v in ENV.items() if k != "ACCESS_LOG_GROUP"}
    assert prod_like_check.main([], environ=env, probe=lambda _u: UpgradeResponse(401, None), reader=FakeReader()) == 1
    assert "ACCESS_LOG_GROUP" in capsys.readouterr().out


def test_main_refuses_prod(capsys: pytest.CaptureFixture[str]) -> None:
    env = {**ENV, "ENVIRONMENT_TYPE": "prod"}
    assert (
        prod_like_check.main([], environ=env, probe=lambda _u: UpgradeResponse(401, None), reader=FakeReader([REFUSED]))
        == 1
    )
    assert "prod" in capsys.readouterr().out


def test_main_builds_real_reader_only_when_not_injected(monkeypatch: pytest.MonkeyPatch) -> None:
    built: list[str] = []

    def fake_client(service: str, _region: str) -> FakeLogs:
        built.append(service)
        return FakeLogs([])

    monkeypatch.setattr(prod_like_check, "aws_client", fake_client)
    code = prod_like_check.main(
        [], environ={**ENV, "ENVIRONMENT_TYPE": "prod"}, probe=lambda _u: UpgradeResponse(401, None)
    )
    assert code == 1
    assert built == []  # the prod guard runs before any client exists
