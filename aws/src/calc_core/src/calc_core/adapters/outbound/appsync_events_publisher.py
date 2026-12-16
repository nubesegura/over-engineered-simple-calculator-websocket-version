"""AppSync Events HTTP publisher: SigV4 signed, batched by 5, bounded retries, never raises.

An optional deadline (absolute time on the publisher clock) bounds one `publish` call: no attempt
starts after it, the request timeout is capped by what is left and the batches that do not fit are
counted as failed.
"""

import json
import logging
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

import botocore.session
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import ReadOnlyCredentials
from botocore.exceptions import BotoCoreError

from calc_core.application.ports.event_publisher import PublishResult

logger = logging.getLogger(__name__)

MAX_EVENTS_PER_REQUEST = 5
DEFAULT_MAX_ATTEMPTS = 3
BACKOFF_BASE_SECONDS = 0.2
DEFAULT_TIMEOUT_SECONDS = 3.0
SIGNING_SERVICE = "appsync"
TOO_MANY_REQUESTS = 429
FIRST_SERVER_ERROR = 500

# transport(url, body, headers, timeout_seconds) -> HTTP status code; network errors raise OSError.
Transport = Callable[[str, bytes, dict[str, str], float], int]
CredentialsProvider = Callable[[], ReadOnlyCredentials | None]
Sleeper = Callable[[float], None]
Clock = Callable[[], float]


def urllib_transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> int:
    """POST with the standard library; HTTP error statuses are returned, not raised."""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return int(response.status)
    except urllib.error.HTTPError as error:
        return error.code


class BotocoreCredentials:
    """Resolve credentials through one botocore session, created on first use and reused."""

    def __init__(self) -> None:
        self._session: botocore.session.Session | None = None

    def __call__(self) -> ReadOnlyCredentials | None:
        if self._session is None:
            self._session = botocore.session.get_session()
        credentials = self._session.get_credentials()
        return credentials.get_frozen_credentials() if credentials else None


class AppSyncEventsPublisher:
    def __init__(
        self,
        http_domain: str,
        region: str,
        transport: Transport = urllib_transport,
        credentials_provider: CredentialsProvider | None = None,
        sleep: Sleeper = time.sleep,
        clock: Clock = time.monotonic,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._url = f"https://{http_domain}/event" if http_domain else ""
        self._region = region
        self._transport = transport
        self._credentials_provider = credentials_provider or BotocoreCredentials()
        self._sleep = sleep
        self._clock = clock
        self._max_attempts = max(1, max_attempts)
        self._timeout_seconds = timeout_seconds

    def publish(self, channel: str, events: list[dict[str, Any]], deadline: float | None = None) -> PublishResult:
        if not self._url:
            logger.debug("events publishing disabled", extra={"channel": channel})
            return PublishResult(skipped=len(events))
        payloads, unserializable = _serialize(events)
        published = failed = 0
        for start in range(0, len(payloads), MAX_EVENTS_PER_REQUEST):
            batch = payloads[start : start + MAX_EVENTS_PER_REQUEST]
            if self._send_batch(channel, batch, deadline):
                published += len(batch)
            else:
                failed += len(batch)
        failed += unserializable
        if unserializable:
            logger.warning("events not serializable", extra={"channel": channel, "count": unserializable})
        return PublishResult(published=published, failed=failed)

    def _remaining(self, deadline: float | None) -> float:
        return float("inf") if deadline is None else deadline - self._clock()

    def _send_batch(self, channel: str, batch: list[str], deadline: float | None) -> bool:
        body = json.dumps({"channel": channel, "events": batch}).encode("utf-8")
        attempt = 0
        while True:
            remaining = self._remaining(deadline)
            if remaining <= 0:
                self._log_failure(channel, batch, attempt, "time budget exhausted")
                return False
            attempt += 1
            retryable = True
            try:
                status = self._transport(
                    self._url,
                    body,
                    self._signed_headers(body),
                    min(self._timeout_seconds, remaining),
                )
                if 200 <= status < 300:
                    return True
                retryable = status == TOO_MANY_REQUESTS or status >= FIRST_SERVER_ERROR
                reason = f"status {status}"
            except (OSError, BotoCoreError) as error:
                reason = type(error).__name__
            except _CredentialsUnavailableError:
                reason = "credentials unavailable"
                retryable = False
            if not retryable or attempt == self._max_attempts:
                self._log_failure(channel, batch, attempt, reason)
                return False
            backoff = BACKOFF_BASE_SECONDS * 2 ** (attempt - 1)
            self._sleep(min(backoff, max(self._remaining(deadline), 0.0)))

    @staticmethod
    def _log_failure(channel: str, batch: list[str], attempts: int, reason: str) -> None:
        logger.error(
            "events publish failed",
            extra={"channel": channel, "count": len(batch), "attempts": attempts, "reason": reason},
        )

    def _signed_headers(self, body: bytes) -> dict[str, str]:
        credentials = self._credentials_provider()
        if credentials is None:
            raise _CredentialsUnavailableError
        request = AWSRequest(
            method="POST",
            url=self._url,
            data=body,
            headers={"Content-Type": "application/json"},
        )
        SigV4Auth(credentials, SIGNING_SERVICE, self._region).add_auth(request)
        return {key: str(value) for key, value in request.headers.items()}


class _CredentialsUnavailableError(Exception):
    pass


def _serialize(events: list[dict[str, Any]]) -> tuple[list[str], int]:
    payloads: list[str] = []
    rejected = 0
    for event in events:
        try:
            payloads.append(json.dumps(event, default=str, allow_nan=False))
        except TypeError, ValueError:
            rejected += 1
    return payloads, rejected
