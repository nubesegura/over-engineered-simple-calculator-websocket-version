"""Post-deploy check that the WebSocket authorizer identity source matches the template (read-only).

The template renders ``IdentitySource`` as ``route.request.header.Sec-WebSocket-Protocol`` when
``AcceptQueryToken`` is ``false`` and omits it when it is ``true`` (dev). Removing a property on a stack update is
not documented to clear it on the deployed authorizer, so after a prod-like rehearsal restores ``true`` a leftover
identity source would make API Gateway answer 401 to every browser connect that carries the token in the query
string, while the stack looks healthy. This reads the authorizers of the API (``apigatewayv2 get-authorizers``) and
fails when the deployed identity source differs from the one the template renders for that parameter.

The API id is the first label of ``WEBSOCKET_URL`` (the ``execute-api`` output). The URL is an identifier: it is
masked before use and never printed; error messages carry no identifier.

Usage: ``python aws/scripts/check_authorizer_identity.py`` with ``WEBSOCKET_URL``, ``ACCEPT_QUERY_TOKEN`` and
``AWS_REGION`` in the environment (the stack output and parameter of the dev deploy). Needs
``apigateway:GET`` on the authorizers of the API.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from botocore.exceptions import BotoCoreError, ClientError

from iac_common import PageLimitError, ScriptError, aws_client, aws_error_code, paginate, read_outputs_file
from mask import Masker

PROD_IDENTITY_SOURCE = "route.request.header.Sec-WebSocket-Protocol"
SCHEME = "wss://"
REQUIRED_VARIABLES = ("WEBSOCKET_URL", "ACCEPT_QUERY_TOKEN", "AWS_REGION")
_API_ID = re.compile(r"[a-z0-9]{6,32}")


class AuthorizerIdentityError(ScriptError):
    """The deployed identity source differs from the template or could not be read; the message is safe to print."""


def api_id_from_url(url: str) -> str:
    """The API id: the first label of the host of a ``wss://<api id>.execute-api...`` URL."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    api_id = host.split(".", 1)[0]
    if not url.startswith(SCHEME) or _API_ID.fullmatch(api_id) is None:
        raise AuthorizerIdentityError("WEBSOCKET_URL must be a wss:// URL of an execute-api endpoint")
    return api_id


def _expected(accept_query: str) -> list[str]:
    if accept_query == "true":
        return []
    if accept_query == "false":
        return [PROD_IDENTITY_SOURCE]
    raise AuthorizerIdentityError("ACCEPT_QUERY_TOKEN must be true or false")


def check_identity_source(client: Any, api_id: str, *, accept_query: str) -> None:
    """Raise AuthorizerIdentityError unless the API has one authorizer with the identity source the template renders."""
    expected = _expected(accept_query)
    try:
        authorizers = list(paginate(client.get_authorizers, "Items", ApiId=api_id))
    except (ClientError, BotoCoreError) as error:
        raise AuthorizerIdentityError(f"get-authorizers failed ({aws_error_code(error)})") from None
    except PageLimitError:
        raise AuthorizerIdentityError("get-authorizers did not end within the page cap") from None
    if len(authorizers) != 1:
        raise AuthorizerIdentityError(f"expected one authorizer on the API, found {len(authorizers)}")
    deployed = list(authorizers[0].get("IdentitySource") or [])
    if deployed != expected:
        raise AuthorizerIdentityError(
            f"the deployed identity source ({len(deployed)} entries) differs from the template for "
            f"AcceptQueryToken={accept_query} (expected {len(expected)} entries); see the runbook for the fix"
        )


def main(argv: Sequence[str] | None = None, *, environ: Mapping[str, str] | None = None, client: Any = None) -> int:
    """Entry point. Returns the exit code: 0 matches, 1 mismatch or error."""
    parser = argparse.ArgumentParser(description="Check of the authorizer identity source")
    parser.add_argument("--outputs-file", help="client_config map written by terragrunt output")
    args = parser.parse_args(list(argv or []))
    environ = os.environ if environ is None else environ
    masker = Masker(environ=environ)
    values = {name: environ.get(name, "").strip() for name in REQUIRED_VARIABLES}
    try:
        if args.outputs_file:
            outputs = read_outputs_file(args.outputs_file)
            values["WEBSOCKET_URL"] = outputs.get("WebSocketUrl", "")
            values["AWS_REGION"] = outputs.get("Region", "")
        missing = [name for name, value in values.items() if not value]
        if missing:
            raise AuthorizerIdentityError(f"{', '.join(missing)} empty or not set")
        masker.mask(values["WEBSOCKET_URL"])
        api_id = api_id_from_url(values["WEBSOCKET_URL"])
        _expected(values["ACCEPT_QUERY_TOKEN"])
        client = client or aws_client("apigatewayv2", values["AWS_REGION"])
        check_identity_source(client, api_id, accept_query=values["ACCEPT_QUERY_TOKEN"])
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    sys.stdout.write("authorizer identity source matches the template\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
