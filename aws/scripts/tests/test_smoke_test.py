"""Smoke test: 401 or 403 pass, other answers fail at once, transport failures retry a bounded number of times."""

from __future__ import annotations

import http.client
import ssl
from pathlib import Path

import pytest

import smoke_test
from iac_common import ScriptError
from smoke_test import SmokeTestError, TransportError

URL = "wss://abc123.example.invalid/dev"


class Probe:
    def __init__(self, *answers: int | Exception) -> None:
        self.answers = list(answers)
        self.calls = 0

    def __call__(self, url: str) -> int:
        self.calls += 1
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.mark.parametrize("status", [401, 403])
def test_refused_upgrade_passes_on_the_first_try(status: int) -> None:
    probe = Probe(status)
    assert smoke_test.run_smoke_test(URL, probe=probe, sleep=lambda _: None) == 1
    assert probe.calls == 1


def test_first_handshake_failures_are_retried_with_the_interval() -> None:
    pauses: list[float] = []
    probe = Probe(TransportError("SSLError"), TransportError("TimeoutError"), 403)
    assert smoke_test.run_smoke_test(URL, probe=probe, sleep=pauses.append, interval=7) == 3
    assert pauses == [7, 7]


@pytest.mark.parametrize("status", [101, 200, 404, 500])
def test_any_other_answer_fails_without_retry(status: int) -> None:
    probe = Probe(status, 403)
    with pytest.raises(SmokeTestError, match=f"answered {status}"):
        smoke_test.run_smoke_test(URL, probe=probe, sleep=lambda _: None)
    assert probe.calls == 1


def test_retries_are_bounded() -> None:
    probe = Probe(*[TransportError("SSLError")] * 3)
    pauses: list[float] = []
    with pytest.raises(SmokeTestError, match=r"after 3 tries \(SSLError\)"):
        smoke_test.run_smoke_test(URL, probe=probe, sleep=pauses.append, tries=3)
    assert probe.calls == 3
    assert len(pauses) == 2


def test_tries_must_be_positive() -> None:
    with pytest.raises(SmokeTestError):
        smoke_test.run_smoke_test(URL, probe=Probe(), tries=0)


def test_the_url_is_never_in_the_failure_message() -> None:
    with pytest.raises(SmokeTestError) as caught:
        smoke_test.run_smoke_test(URL, probe=Probe(200), sleep=lambda _: None)
    assert "abc123" not in str(caught.value)


class FakeConnection:
    """Stands in for http.client.HTTPSConnection: records the request and answers a fixed status."""

    instances: list[FakeConnection] = []
    failure: Exception | None = None

    def __init__(self, host: str, port: int, *, timeout: int, context: ssl.SSLContext) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.request_args: tuple[str, str, dict[str, str]] | None = None
        self.closed = False
        FakeConnection.instances.append(self)

    def request(self, method: str, path: str, headers: dict[str, str]) -> None:
        if FakeConnection.failure:
            raise FakeConnection.failure
        self.request_args = (method, path, headers)

    def getresponse(self) -> FakeConnection:
        return self

    status = 403
    headers: dict[str, str] = {}

    def getheader(self, name: str) -> str | None:
        return FakeConnection.headers.get(name)

    def close(self) -> None:
        self.closed = True


def test_the_real_probe_sends_an_unauthenticated_upgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeConnection.instances, FakeConnection.failure = [], None
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    assert smoke_test.upgrade_status(URL) == 403
    connection = FakeConnection.instances[0]
    assert connection.request_args is not None
    method, path, headers = connection.request_args
    assert (method, path) == ("GET", "/dev")
    assert headers["Upgrade"] == "websocket"
    assert "Authorization" not in headers
    assert connection.port == 443
    assert connection.timeout == smoke_test.REQUEST_TIMEOUT_SECONDS
    assert connection.closed


def test_the_real_probe_returns_the_request_id_header(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeConnection.instances, FakeConnection.failure = [], None
    FakeConnection.headers = {smoke_test.REQUEST_ID_HEADER: "req-1"}
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    try:
        assert smoke_test.upgrade_response(URL) == (403, "req-1")
    finally:
        FakeConnection.headers = {}
    assert smoke_test.upgrade_response(URL) == (403, None)


def test_the_real_probe_turns_connection_errors_into_transport_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeConnection.instances, FakeConnection.failure = [], ssl.SSLError("handshake failed for abc123")
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    with pytest.raises(TransportError) as caught:
        smoke_test.upgrade_status(URL)
    assert str(caught.value) == "SSLError"
    assert FakeConnection.instances[0].closed


@pytest.mark.parametrize("url", ["https://abc123.example.invalid/dev", "wss://", ""])
def test_only_wss_urls_are_accepted(url: str) -> None:
    with pytest.raises(SmokeTestError):
        smoke_test.upgrade_status(url)


def test_main_masks_the_url_and_reports_a_pass(capsys: pytest.CaptureFixture[str]) -> None:
    code = smoke_test.main([], environ={"WEBSOCKET_URL": URL}, probe=Probe(401), sleep=lambda _: None)
    out = capsys.readouterr().out
    assert code == 0
    assert out.startswith(f"::add-mask::{URL}\n")
    assert "abc123" not in out.split("\n", 1)[1]


def test_main_fails_with_a_sanitized_annotation(capsys: pytest.CaptureFixture[str]) -> None:
    code = smoke_test.main(["--tries", "1"], environ={"WEBSOCKET_URL": URL}, probe=Probe(200), sleep=lambda _: None)
    assert code == 1
    assert "::error::the unauthenticated upgrade answered 200" in capsys.readouterr().out


def test_main_names_the_variable_when_it_is_empty(capsys: pytest.CaptureFixture[str]) -> None:
    assert smoke_test.main(["--url-variable", "OTHER"], environ={}) == 1
    assert "OTHER is empty or not set" in capsys.readouterr().out


def test_smoke_errors_are_script_errors() -> None:
    assert issubclass(SmokeTestError, ScriptError)


def test_the_module_runs_no_subprocess() -> None:
    assert "subprocess" not in Path(smoke_test.__file__).read_text(encoding="utf-8")


def test_prod_expects_401_because_the_identity_source_refuses_before_the_authorizer() -> None:
    assert (
        smoke_test.run_smoke_test(URL, probe=Probe(401), sleep=lambda _: None, accepted=smoke_test.PROD_STATUSES) == 1
    )
    with pytest.raises(SmokeTestError, match="answered 403, expected 401"):
        smoke_test.run_smoke_test(URL, probe=Probe(403), sleep=lambda _: None, accepted=smoke_test.PROD_STATUSES)


def test_the_probe_offers_no_subprotocol_and_no_token(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeConnection.instances, FakeConnection.failure = [], None
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    smoke_test.upgrade_status(URL)
    assert FakeConnection.instances[0].request_args is not None
    headers = FakeConnection.instances[0].request_args[2]
    assert not {name.lower() for name in headers} & {"sec-websocket-protocol", "authorization"}


def test_main_with_the_prod_flag_refuses_a_403(capsys: pytest.CaptureFixture[str]) -> None:
    code = smoke_test.main(
        ["--tries", "1", "--prod"], environ={"WEBSOCKET_URL": URL}, probe=Probe(403), sleep=lambda _: None
    )
    assert code == 1
    assert "expected 401" in capsys.readouterr().out
    assert smoke_test.main(["--prod"], environ={"WEBSOCKET_URL": URL}, probe=Probe(401), sleep=lambda _: None) == 0
