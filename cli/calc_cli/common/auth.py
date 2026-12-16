"""Cognito sign-in, token storage with automatic refresh and local claim reading."""

import base64
import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any, Protocol, cast

import boto3
from botocore import UNSIGNED
from botocore.config import Config as BotocoreConfig

from calc_cli.common.config import CalcHome, CliError, Config

GENERIC_LOGIN_ERROR = "sign-in failed; check your email and password"
_EXPIRY_MARGIN_SECONDS = 30


class CognitoClient(Protocol):
    def initiate_auth(self, **kwargs: Any) -> dict[str, Any]: ...


def cognito_client(region: str) -> CognitoClient:
    # InitiateAuth of the public app client takes no AWS credentials: an unsigned client never reads
    # the local AWS credential chain, so a missing or broken profile cannot break sign-in.
    client: Any = boto3.client(
        "cognito-idp", region_name=region, config=BotocoreConfig(signature_version=UNSIGNED)
    )
    return cast(CognitoClient, client)


@dataclass(frozen=True)
class Tokens:
    id_token: str
    access_token: str
    refresh_token: str
    expires_at: float


def _tokens_from_result(result: dict[str, Any], refresh_token: str, now: float) -> Tokens:
    return Tokens(
        id_token=result["IdToken"],
        access_token=result["AccessToken"],
        refresh_token=result.get("RefreshToken", refresh_token),
        expires_at=now + float(result["ExpiresIn"]),
    )


def login(
    client: CognitoClient,
    config: Config,
    email: str,
    password: str,
    home: CalcHome,
    now: Callable[[], float] = time.time,
) -> None:
    try:
        response = client.initiate_auth(
            ClientId=config.client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": email, "PASSWORD": password},
        )
        tokens = _tokens_from_result(response["AuthenticationResult"], "", now())
    except Exception:
        # Same message for every cause so the output does not reveal which part was wrong.
        raise CliError(GENERIC_LOGIN_ERROR) from None
    home.write_private(home.tokens_path, asdict(tokens))


def logout(home: CalcHome) -> None:
    home.tokens_path.unlink(missing_ok=True)


def load_tokens(home: CalcHome) -> Tokens:
    data = home.read_json(home.tokens_path)
    if data is None:
        raise CliError("not signed in; run 'calc login' first")
    try:
        return Tokens(**data)
    except TypeError:
        raise CliError("token file is invalid; run 'calc login' again") from None


def valid_id_token(
    client: CognitoClient,
    config: Config,
    home: CalcHome,
    now: Callable[[], float] = time.time,
) -> str:
    """Return the ID token, refreshing the session first when it has expired."""
    tokens = load_tokens(home)
    if tokens.expires_at - _EXPIRY_MARGIN_SECONDS > now():
        return tokens.id_token
    try:
        response = client.initiate_auth(
            ClientId=config.client_id,
            AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": tokens.refresh_token},
        )
        refreshed = _tokens_from_result(
            response["AuthenticationResult"], tokens.refresh_token, now()
        )
    except Exception:
        raise CliError("session expired; run 'calc login' again") from None
    home.write_private(home.tokens_path, asdict(refreshed))
    return refreshed.id_token


def identity_from_token(id_token: str) -> tuple[str, str]:
    """Read email and sub from the ID token payload; no network, no signature check."""
    try:
        payload = id_token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return str(claims["email"]), str(claims["sub"])
    except (IndexError, ValueError, KeyError):
        raise CliError("token file is invalid; run 'calc login' again") from None
