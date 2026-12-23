"""Smoke test of the WebSocket API after a deploy (requirement 14.4).

An unauthenticated upgrade request (no token, no subprotocol) must be refused with 401 or 403: the API is
reachable, the certificate and the stage work and the authorizer fails closed. In prod the authorizer has an
identity source, so API Gateway itself answers 401 to a client that offers no `Sec-WebSocket-Protocol`; there only
401 passes. Only a transport failure (connection, TLS handshake, timeout) is retried,
because the first handshake right after a deploy can fail; any HTTP answer other than 401 or 403 fails at once.
The URL is an identifier: it is masked before use and never printed.

Usage: ``python aws/scripts/smoke_test.py [--url-variable WEBSOCKET_URL | --outputs-file PATH] [--prod]`` (the URL is
read from that variable, or from the client map of the Terraform path, which must hold every client value).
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
from typing import NamedTuple
from urllib.parse import urlsplit

from iac_common import ScriptError, read_outputs_file
from mask import Masker

REFUSED_STATUSES = frozenset({401, 403})
PROD_STATUSES = frozenset({401})
DEFAULT_TRIES = 6
# Names that the client map of the Terraform path must hold, as the root stack outputs of CloudFormation.
CLIENT_OUTPUTS = (
    "Region",
    "UserPoolId",
    "UserPoolClientId",
    "GraphQlUrl",
    "WebSocketUrl",
    "EventsHttpDomain",
    "EventsRealtimeDomain",
)
DEFAULT_INTERVAL_SECONDS = 10.0
REQUEST_TIMEOUT_SECONDS = 10
SCHEME = "wss://"
REQUEST_ID_HEADER = "x-amzn-RequestId"

Probe = Callable[[str], int]
Sleep = Callable[[float], None]


class TransportError(Exception):
    """The request did not complete (connection, TLS handshake or timeout); the message is the error class only."""


class SmokeTestError(ScriptError):
    """The smoke test failed; the message never carries the URL."""


class UpgradeResponse(NamedTuple):
    """The answer to an upgrade request: the HTTP status and the request id header when API Gateway sent one."""

    status: int
    request_id: str | None


def upgrade_status(url: str) -> int:
    """Send an unauthenticated WebSocket upgrade request over HTTPS and return the HTTP status."""
    return upgrade_response(url).status


def upgrade_response(url: str) -> UpgradeResponse:
    """Send an unauthenticated WebSocket upgrade request over HTTPS and return the status and the request id."""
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
        response = connection.getresponse()
        return UpgradeResponse(response.status, response.getheader(REQUEST_ID_HEADER))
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
    accepted: frozenset[int] = REFUSED_STATUSES,
) -> int:
    """Return the attempt that passed (answer in `accepted`).

    Raise SmokeTestError on a wrong answer or when every try fails to connect.
    """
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
        if status in accepted:
            return attempt
        expected = " or ".join(str(code) for code in sorted(accepted))
        raise SmokeTestError(f"the unauthenticated upgrade answered {status}, expected {expected}")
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
    parser.add_argument("--outputs-file", help="client_config map written by terragrunt output")
    parser.add_argument("--tries", type=int, default=DEFAULT_TRIES)
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL_SECONDS)
    parser.add_argument("--prod", action="store_true", help="expect 401 only (the identity source of prod)")
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    masker = Masker(environ=environ)
    url = environ.get(args.url_variable, "").strip()
    try:
        if args.outputs_file:
            outputs = read_outputs_file(args.outputs_file)
            missing = [name for name in CLIENT_OUTPUTS if not outputs.get(name)]
            if missing:
                raise SmokeTestError(f"the outputs file lacks: {', '.join(missing)}")
            url = outputs["WebSocketUrl"]
        if not url:
            raise SmokeTestError(f"{args.url_variable} is empty or not set")
        masker.mask(url)
        attempt = run_smoke_test(
            url,
            probe=probe,
            sleep=sleep,
            tries=args.tries,
            interval=args.interval,
            accepted=PROD_STATUSES if args.prod else REFUSED_STATUSES,
        )
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    sys.stdout.write(f"smoke test passed (attempt {attempt}): unauthenticated upgrade refused\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
