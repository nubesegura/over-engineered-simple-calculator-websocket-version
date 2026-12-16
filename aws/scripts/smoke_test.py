"""Smoke test of the WebSocket API after a deploy (requirement 14.4).

An unauthenticated upgrade request must be refused with 401 or 403: the API is reachable, the certificate and the
stage work and the authorizer fails closed. Only a transport failure (connection, TLS handshake, timeout) is retried,
because the first handshake right after a deploy can fail; any HTTP answer other than 401 or 403 fails at once.
The URL is an identifier: it is masked before use and never printed.

Usage: ``python aws/scripts/smoke_test.py [--url-variable WEBSOCKET_URL]`` (the URL is read from that variable).
"""

from __future__ import annotations

import argparse
import base64
import http.client
import os
import secrets
import ssl
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import urlsplit

from iac_common import ScriptError
from mask import Masker

REFUSED_STATUSES = frozenset({401, 403})
DEFAULT_TRIES = 6
DEFAULT_INTERVAL_SECONDS = 10.0
REQUEST_TIMEOUT_SECONDS = 10
SCHEME = "wss://"

Probe = Callable[[str], int]
Sleep = Callable[[float], None]


class TransportError(Exception):
    """The request did not complete (connection, TLS handshake or timeout); the message is the error class only."""


class SmokeTestError(ScriptError):
    """The smoke test failed; the message never carries the URL."""


def upgrade_status(url: str) -> int:
    """Send an unauthenticated WebSocket upgrade request over HTTPS and return the HTTP status."""
    parts = urlsplit(url)
    if not url.startswith(SCHEME) or not parts.hostname:
        raise SmokeTestError("the WebSocket URL must start with wss://")
    headers = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode("ascii"),
    }
    connection = http.client.HTTPSConnection(
        parts.hostname, parts.port or 443, timeout=REQUEST_TIMEOUT_SECONDS, context=ssl.create_default_context()
    )
    try:
        connection.request("GET", parts.path or "/", headers=headers)
        return connection.getresponse().status
    except (OSError, http.client.HTTPException) as exc:
        raise TransportError(type(exc).__name__) from None
    finally:
        connection.close()


def run_smoke_test(
    url: str,
    *,
    probe: Probe = upgrade_status,
    sleep: Sleep = time.sleep,
    tries: int = DEFAULT_TRIES,
    interval: float = DEFAULT_INTERVAL_SECONDS,
) -> int:
    """Return the attempt that passed; raise SmokeTestError on a wrong answer or when every try fails to connect."""
    if tries < 1:
        raise SmokeTestError("tries must be at least 1")
    last_error = "no attempt made"
    for attempt in range(1, tries + 1):
        try:
            status = probe(url)
        except TransportError as exc:
            last_error = str(exc)
            if attempt < tries:
                sleep(interval)
            continue
        if status in REFUSED_STATUSES:
            return attempt
        raise SmokeTestError(f"the unauthenticated upgrade answered {status}, expected 401 or 403")
    raise SmokeTestError(f"no HTTP answer after {tries} tries ({last_error})")


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    probe: Probe = upgrade_status,
    sleep: Sleep = time.sleep,
) -> int:
    """Entry point. Returns the exit code: 0 passed, 1 failed."""
    parser = argparse.ArgumentParser(description="Smoke test of the WebSocket API")
    parser.add_argument("--url-variable", default="WEBSOCKET_URL", help="variable that holds the wss:// URL")
    parser.add_argument("--tries", type=int, default=DEFAULT_TRIES)
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_SECONDS)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    masker = Masker(environ=environ)
    url = environ.get(args.url_variable, "").strip()
    try:
        if not url:
            raise SmokeTestError(f"{args.url_variable} is empty or not set")
        masker.mask(url)
        attempt = run_smoke_test(url, probe=probe, sleep=sleep, tries=args.tries, interval=args.interval)
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    sys.stdout.write(f"smoke test passed (attempt {attempt}): unauthenticated upgrade refused\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
