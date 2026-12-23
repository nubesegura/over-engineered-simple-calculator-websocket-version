"""Smoke test of the WebSocket API against the shared Cognito pool (dev only, owner credentials).

Signs in the webpage test user with the webpage app client (USER_PASSWORD_AUTH, secret hash), opens the
WebSocket with the ID token in the `token` query parameter, sends one `calculate` with a fresh txId and expects a
`result`, repeats the same txId and expects the identical result (idempotency), and checks that a token issued to
another app client of the pool (wrong audience) is refused. That last check runs only when `--other-client-id` is
given (the shared pool has no second client yet); otherwise it is reported as SKIP.

With `--use-custom-url` the URL is the WebSocketCustomUrl output of the dev stack; it is validated first (the strict parser
of custom_url.py: wss, host `wss.*`, no userinfo, port, query, fragment, trailing dot or amazonaws.com host) and refused
before the secret is read.

The client secret is read at run time from the Secrets Manager secret named by `--secret-id`, with the owner's AWS
profile. The password comes from the WS_SMOKE_PASSWORD variable or a hidden prompt. Tokens, the secret, the password
and the URL with the token are never printed or written. The script refuses to run against prod.

Usage: python scripts/e2e/ws_shared_smoke.py --client-id ID --secret-id NAME [--other-client-id ID] [--ws-url URL | --use-custom-url]
Exit codes: 0 every check passed, 1 a check failed, 2 usage or refusal.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import logging
import os
import sys
import uuid
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_env
from auth_e2e_aws import load_outputs_file
from custom_url import split_custom_ws_url

DEFAULT_USER = "test-user-1@example.com"
PASSWORD_VARIABLE = "WS_SMOKE_PASSWORD"
REFUSED_STATUSES = (401, 403)
TIMEOUT_SECONDS = 10.0
CUSTOM_URL_OUTPUT = "WebSocketCustomUrl"
# Offered on every connect: an API without the dev query path answers 401 to a client that offers nothing.
WS_SUBPROTOCOL = "oecalc.v1"

# The library logs the handshake at DEBUG and the URL carries the token: keep it quiet whatever the root level is.
logging.getLogger("websockets").setLevel(logging.WARNING)


class Refused(Exception):
    """The WebSocket upgrade was answered with an HTTP status instead of 101."""

    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status


class Socket(Protocol):
    def send(self, message: str) -> None: ...

    def recv(self, timeout: float) -> str: ...


Connector = Callable[[str], AbstractContextManager[Socket]]


class CognitoClient(Protocol):
    def initiate_auth(self, **kwargs: Any) -> dict[str, Any]: ...


def secret_hash(username: str, client_id: str, client_secret: str) -> str:
    digest = hmac.new(
        client_secret.encode(), (username + client_id).encode(), hashlib.sha256
    ).digest()
    return base64.b64encode(digest).decode()


def sign_in(
    cognito: CognitoClient, username: str, password: str, client_id: str, client_secret: str | None
) -> str:
    """Return the ID token of the user (never printed)."""
    parameters = {"USERNAME": username, "PASSWORD": password}
    if client_secret:
        parameters["SECRET_HASH"] = secret_hash(username, client_id, client_secret)
    response = cognito.initiate_auth(
        AuthFlow="USER_PASSWORD_AUTH", ClientId=client_id, AuthParameters=parameters
    )
    return str(response["AuthenticationResult"]["IdToken"])


def parse_client_secret(secret_string: str, key: str) -> str:
    """The secret is either a JSON object holding `key` or the bare value."""
    try:
        document = json.loads(secret_string)
    except ValueError:
        return secret_string.strip()
    if isinstance(document, dict) and isinstance(document.get(key), str):
        return str(document[key])
    raise SystemExit(f"error: the secret has no string field {key!r}")


def token_url(ws_url: str, token: str) -> str:
    base = (
        ws_url if urlsplit(ws_url).path else f"{ws_url}/"
    )  # the custom domain has no stage segment
    return f"{base}?token={quote(token, safe='')}"


def calculate_message(tx_id: str) -> str:
    return json.dumps({"action": "calculate", "txId": tx_id, "a": "6", "b": "7", "op": "MULTIPLY"})


def exchange(connector: Connector, url: str, message: str) -> dict[str, Any]:
    with connector(url) as socket:
        socket.send(message)
        reply: dict[str, Any] = json.loads(socket.recv(TIMEOUT_SECONDS))
    return reply


def check_calculation(connector: Connector, url: str, tx_id: str) -> list[str]:
    """Run the same calculation twice; return the failures (empty when it passed)."""
    first = exchange(connector, url, calculate_message(tx_id))
    if first.get("type") != "result" or first.get("calculation", {}).get("result") != 42:
        return [f"first reply is not the expected result (type={first.get('type')!r})"]
    second = exchange(connector, url, calculate_message(tx_id))
    if second != first:
        return ["the repeated txId did not return the identical result"]
    return []


def check_refused(connector: Connector, url: str) -> list[str]:
    try:
        with connector(url):
            return ["the connection was accepted"]
    except Refused as refusal:
        if refusal.status in REFUSED_STATUSES:
            return []
        return [f"refused with unexpected status {refusal.status}"]


def run_checks(
    connector: Connector,
    ws_url: str,
    valid_token: str,
    wrong_audience_token: str | None,
    tx_id: str,
) -> dict[str, list[str]]:
    results = {
        "calculate and idempotent repeat": check_calculation(
            connector, token_url(ws_url, valid_token), tx_id
        )
    }
    if wrong_audience_token is not None:
        results["wrong audience refused"] = check_refused(
            connector, token_url(ws_url, wrong_audience_token)
        )
    return results


@contextmanager
def websockets_connector(url: str) -> Iterator[Socket]:
    from websockets.exceptions import InvalidStatus
    from websockets.sync.client import connect
    from websockets.typing import Subprotocol

    try:
        with connect(
            url, subprotocols=[Subprotocol(WS_SUBPROTOCOL)], open_timeout=TIMEOUT_SECONDS
        ) as connection:
            yield _Adapter(connection)
    except InvalidStatus as error:
        raise Refused(error.response.status_code) from None


class _Adapter:
    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def send(self, message: str) -> None:
        self._connection.send(message)

    def recv(self, timeout: float) -> str:
        return str(self._connection.recv(timeout=timeout))


def read_password(prompt: Callable[[str], str] = getpass.getpass) -> str:
    password = os.environ.get(PASSWORD_VARIABLE) or prompt(
        f"Password of the test user ({PASSWORD_VARIABLE} not set): "
    )
    if not password:
        raise SystemExit("error: an empty password was given")
    return password


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0] if __doc__ else None)
    parser.add_argument("--env", default=e2e_env.default_env(), help="dev only; prod is refused")
    parser.add_argument(
        "--profile", help="AWS profile of the owner (default: the environment profile)"
    )
    parser.add_argument(
        "--stack",
        help="stack to read the WebSocketUrl output from (default: the environment stack)",
    )
    parser.add_argument(
        "--outputs-file",
        type=Path,
        help="outputs of the Terraform path, read instead of the stack outputs",
    )
    urls = parser.add_mutually_exclusive_group()
    urls.add_argument(
        "--ws-url", help="wss URL of the stage (default: the WebSocketUrl output of the stack)"
    )
    urls.add_argument(
        "--use-custom-url",
        action="store_true",
        help="use the WebSocketCustomUrl output (wss://wss.<web domain>) of the dev stack instead of the stage URL",
    )
    parser.add_argument("--client-id", required=True, help="webpage app client ID")
    parser.add_argument(
        "--other-client-id",
        help="another app client of the pool, for the audience check (skipped when omitted)",
    )
    parser.add_argument(
        "--secret-id",
        required=True,
        help="Secrets Manager secret holding the webpage client secret",
    )
    parser.add_argument(
        "--secret-key",
        default="clientSecret",
        help="JSON field of the secret (default clientSecret)",
    )
    parser.add_argument("--username", default=DEFAULT_USER)
    return parser.parse_args(argv)


def stage_of(ws_url: str) -> str:
    return urlsplit(ws_url).path.strip("/")


def refuse_unless_dev(args: argparse.Namespace) -> None:
    """Allow-list: only the dev environment, dev stack, dev profile and a URL of the `dev` stage pass."""
    allowed = (
        args.env == "dev"
        and args.stack in (None, e2e_env.stack_name("dev"))
        and not (args.stack and args.outputs_file)
        and args.profile in (None, e2e_env.profile_name("dev"))
        and (args.ws_url is None or stage_of(args.ws_url) == "dev")
    )
    if not allowed:
        raise SystemExit("refused: this script runs against dev only")


def main(
    argv: list[str] | None = None, session: Any = None, connector: Connector | None = None
) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    refuse_unless_dev(args)
    if session is None:
        import boto3

        session = boto3.Session(
            profile_name=args.profile or e2e_env.profile_name(args.env), region_name=e2e_env.REGION
        )
    try:
        results = run(args, session, connector or websockets_connector)
    except Exception as error:  # noqa: BLE001 - report the type only
        # Only the exception type and the AWS error code: messages and URLs could carry secrets.
        print(f"FAIL the smoke test stopped: {type(error).__name__}{_aws_code(error)}")
        return 1
    for name, failures in results.items():
        print(f"{'FAIL' if failures else 'PASS'} {name}")
        for text in failures:
            print(f"  - {text}")
    return 1 if any(results.values()) else 0


def _aws_code(error: Exception) -> str:
    response = getattr(error, "response", None)
    code = response.get("Error", {}).get("Code") if isinstance(response, dict) else None
    return f" ({code})" if isinstance(code, str) else ""


def run(args: argparse.Namespace, session: Any, connector: Connector) -> dict[str, list[str]]:
    stack = args.stack or e2e_env.stack_name(args.env)
    if args.outputs_file:
        # Only a file of the dev stage is accepted, before any of its URLs receives a token.
        values = load_outputs_file(args.outputs_file)
        if stage_of(values.get("WebSocketUrl", "")) != "dev":
            raise SystemExit("refused: the outputs file is not of a dev stage")

        def output(key: str) -> str:
            if key not in values:
                raise SystemExit(f"error: the outputs file has no {key} value")
            return values[key]

    else:

        def output(key: str) -> str:
            return stack_output(session, stack, key)

    if args.use_custom_url:
        # The allow-list already pinned the dev stack and profile; the URL comes only from that stack's output and
        # is validated (shared strict parser) before the secret is read or any token is issued.
        try:
            host, _ = split_custom_ws_url(output(CUSTOM_URL_OUTPUT), allow_path=False)
        except ValueError:
            raise SystemExit(
                "refused: the WebSocketCustomUrl output is not a custom wss://wss.<domain> URL"
            ) from None
        ws_url = (
            f"wss://{host}"  # rebuilt from the validated host: nothing else of the output is used
        )
    else:
        ws_url = args.ws_url or (
            output("WebSocketUrl") if args.outputs_file else stack_websocket_url(session, stack)
        )
        if stage_of(ws_url) != "dev":
            raise SystemExit("refused: the WebSocket URL is not a dev stage")
    secret = session.client("secretsmanager").get_secret_value(SecretId=args.secret_id)[
        "SecretString"
    ]
    client_secret = parse_client_secret(secret, args.secret_key)
    password = read_password()
    cognito = session.client("cognito-idp")
    valid = sign_in(cognito, args.username, password, args.client_id, client_secret)
    other = (
        sign_in(cognito, args.username, password, args.other_client_id, None)
        if args.other_client_id
        else None
    )
    if other is None:
        print("SKIP wrong audience refused (no --other-client-id)")
    return run_checks(connector, ws_url, valid, other, str(uuid.uuid4()))


def stack_websocket_url(session: Any, stack: str) -> str:
    return stack_output(session, stack, "WebSocketUrl")


def stack_output(session: Any, stack: str, key: str) -> str:
    outputs = (
        session.client("cloudformation")
        .describe_stacks(StackName=stack)["Stacks"][0]
        .get("Outputs", [])
    )
    for output in outputs:
        if output["OutputKey"] == key:
            return str(output["OutputValue"])
    raise SystemExit(f"error: stack {stack} has no {key} output")


if __name__ == "__main__":
    sys.exit(main())
