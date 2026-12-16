import json
import logging
from decimal import Decimal
from typing import Any

import pytest
from botocore.credentials import ReadOnlyCredentials

from calc_core.adapters.outbound.appsync_events_publisher import (
    AppSyncEventsPublisher,
    urllib_transport,
)
from calc_core.application.ports.event_publisher import PublishResult
from calc_core.config.container import Settings, build_event_publisher
from calc_core.domain.errors import ValidationError

DOMAIN = "abc123.appsync-api.us-east-2.amazonaws.com"
FAKE_CREDENTIALS = ReadOnlyCredentials("AKIAFAKEFAKEFAKEFAKE", "fake-secret-value", "fake-token")


class FakeTransport:
    def __init__(self, *outcomes: int | Exception) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[tuple[str, dict[str, Any], dict[str, str], float]] = []

    def __call__(self, url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        self.calls.append((url, json.loads(body), headers, timeout))
        outcome = self.outcomes.pop(0) if self.outcomes else 200
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def make_publisher(
    transport: FakeTransport, credentials: ReadOnlyCredentials | None = FAKE_CREDENTIALS
) -> tuple[AppSyncEventsPublisher, list[float]]:
    sleeps: list[float] = []
    publisher = AppSyncEventsPublisher(
        DOMAIN,
        "us-east-2",
        transport=transport,
        credentials_provider=lambda: credentials,
        sleep=sleeps.append,
    )
    return publisher, sleeps


def events(count: int) -> list[dict[str, Any]]:
    return [{"n": index} for index in range(count)]


def test_request_is_signed_and_targets_the_event_endpoint() -> None:
    transport = FakeTransport()
    publisher, _ = make_publisher(transport)

    result = publisher.publish("ops/calculations", [{"txId": "t1", "value": Decimal("1.5")}])

    url, body, headers, timeout = transport.calls[0]
    assert result == PublishResult(published=1)
    assert url == f"https://{DOMAIN}/event"
    assert body == {"channel": "ops/calculations", "events": ['{"txId": "t1", "value": "1.5"}']}
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAFAKE")
    assert "/us-east-2/appsync/aws4_request" in headers["Authorization"]
    assert headers["X-Amz-Security-Token"] == "fake-token"
    assert timeout > 0


def test_twelve_events_are_split_in_batches_of_five() -> None:
    transport = FakeTransport()
    publisher, _ = make_publisher(transport)

    result = publisher.publish("ops/calculations", events(12))

    assert [len(call[1]["events"]) for call in transport.calls] == [5, 5, 2]
    assert result == PublishResult(published=12)


def test_server_errors_are_retried_with_backoff_then_succeed() -> None:
    transport = FakeTransport(503, 429, 200)
    publisher, sleeps = make_publisher(transport)

    assert publisher.publish("c", events(1)) == PublishResult(published=1)
    assert len(transport.calls) == 3
    assert sleeps == [0.2, 0.4]


def test_network_errors_exhaust_three_attempts_and_are_counted_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    transport = FakeTransport(TimeoutError("boom"), ConnectionError(), OSError())
    publisher, _ = make_publisher(transport)

    with caplog.at_level(logging.ERROR):
        result = publisher.publish("ops/calculations", events(2))

    assert result == PublishResult(failed=2)
    assert len(transport.calls) == 3
    record = caplog.records[0]
    assert (record.channel, record.count, record.attempts) == ("ops/calculations", 2, 3)  # type: ignore[attr-defined]
    assert "fake-secret-value" not in caplog.text
    assert "AWS4-HMAC" not in caplog.text


def test_client_error_is_not_retried() -> None:
    transport = FakeTransport(403)
    publisher, sleeps = make_publisher(transport)

    assert publisher.publish("c", events(1)) == PublishResult(failed=1)
    assert len(transport.calls) == 1
    assert sleeps == []


def test_one_failed_batch_does_not_stop_the_next() -> None:
    transport = FakeTransport(400, 200)
    publisher, _ = make_publisher(transport)

    assert publisher.publish("c", events(6)) == PublishResult(published=1, failed=5)


def test_missing_credentials_fail_without_calling_the_transport() -> None:
    transport = FakeTransport()
    publisher, _ = make_publisher(transport, credentials=None)

    assert publisher.publish("c", events(1)) == PublishResult(failed=1)
    assert transport.calls == []


def test_unserializable_event_is_counted_and_the_rest_is_sent() -> None:
    transport = FakeTransport()
    publisher, _ = make_publisher(transport)

    result = publisher.publish("c", [{"bad": float("nan")}, {"ok": 1}])

    assert result == PublishResult(published=1, failed=1)
    assert transport.calls[0][1]["events"] == ['{"ok": 1}']


def test_empty_domain_disables_publishing() -> None:
    transport = FakeTransport()
    publisher = AppSyncEventsPublisher("", "us-east-2", transport=transport)

    assert publisher.publish("c", events(3)) == PublishResult(skipped=3)
    assert transport.calls == []


def test_urllib_transport_returns_http_error_status_without_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.error
    import urllib.request

    def fail(request: object, timeout: float) -> object:
        raise urllib.error.HTTPError("https://x", 502, "bad gateway", None, None)  # type: ignore[arg-type]

    monkeypatch.setattr(urllib.request, "urlopen", fail)

    assert urllib_transport("https://x/event", b"{}", {}, 1.0) == 502


def test_factory_builds_a_disabled_publisher_when_domain_is_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TABLE_CALCULATIONS", "t1")
    monkeypatch.setenv("TABLE_IDEMPOTENCY", "t2")
    monkeypatch.delenv("EVENTS_HTTP_DOMAIN", raising=False)

    publisher = build_event_publisher(Settings.from_env())

    assert publisher.publish("c", events(2)) == PublishResult(skipped=2)


def test_settings_reject_a_domain_that_is_not_a_host_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TABLE_CALCULATIONS", "t1")
    monkeypatch.setenv("TABLE_IDEMPOTENCY", "t2")
    monkeypatch.setenv("EVENTS_HTTP_DOMAIN", "evil.example/path?x=1")

    with pytest.raises(ValidationError):
        Settings.from_env()


def test_attempts_and_timeout_are_configurable() -> None:
    transport = FakeTransport(503, 503)
    sleeps: list[float] = []
    publisher = AppSyncEventsPublisher(
        DOMAIN,
        "us-east-2",
        transport=transport,
        credentials_provider=lambda: FAKE_CREDENTIALS,
        sleep=sleeps.append,
        max_attempts=1,
        timeout_seconds=1.0,
    )

    result = publisher.publish("c", events(1))

    assert result == PublishResult(failed=1)
    assert len(transport.calls) == 1
    assert transport.calls[0][3] == 1.0
    assert sleeps == []


def test_botocore_session_is_created_once_per_publisher(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[int] = []

    class FakeSession:
        def get_credentials(self) -> None:
            return None

    def get_session() -> FakeSession:
        created.append(1)
        return FakeSession()

    monkeypatch.setattr("botocore.session.get_session", get_session)
    transport = FakeTransport()
    publisher = AppSyncEventsPublisher(DOMAIN, "us-east-2", transport=transport)

    publisher.publish("c", events(1))
    publisher.publish("c", events(1))

    assert created == [1]
    assert transport.calls == []


class SlowTransport:
    """Every request hangs for its whole timeout on a fake clock, then fails."""

    def __init__(self, clock: list[float]) -> None:
        self.clock = clock
        self.timeouts: list[float] = []

    def __call__(self, url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
        self.timeouts.append(timeout)
        self.clock[0] += timeout
        raise TimeoutError


def test_deadline_caps_the_timeout_and_stops_new_attempts_when_exhausted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock = [0.0]
    transport = SlowTransport(clock)

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    publisher = AppSyncEventsPublisher(
        DOMAIN,
        "us-east-2",
        transport=transport,
        credentials_provider=lambda: FAKE_CREDENTIALS,
        sleep=sleep,
        clock=lambda: clock[0],
    )

    with caplog.at_level(logging.ERROR):
        result = publisher.publish("c", events(12), deadline=5.0)

    assert result == PublishResult(failed=12)
    assert transport.timeouts == [3.0, pytest.approx(1.8)]
    assert clock[0] <= 5.0 + 0.001
    assert [getattr(r, "reason", "") for r in caplog.records][-1] == "time budget exhausted"


def test_without_a_deadline_the_timeout_is_not_capped() -> None:
    transport = FakeTransport()
    publisher, _ = make_publisher(transport)

    publisher.publish("c", events(1))

    assert transport.calls[0][3] == 3.0
