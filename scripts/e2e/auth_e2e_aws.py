"""AWS side of the authenticated e2e driver: stack outputs, temporary user, tokens, log reads and the alarm."""

from __future__ import annotations

import json
import secrets
import string
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from e2e_redact import Masker, describe_error

PASSWORD_LENGTH = 24
SYMBOLS = "!#$%^*()-_=+"
MAX_LOG_PAGES = 10
T = TypeVar("T")

REQUIRED_OUTPUTS = (
    "UserPoolId",
    "UserPoolClientId",
    "GraphQlUrl",
    "WebSocketUrl",
    "EventsHttpDomain",
    "EventsRealtimeDomain",
)


class MissingOutputs(Exception):
    """The stack lacks outputs the driver needs (their names are not secrets)."""

    def __init__(self, names: list[str]) -> None:
        super().__init__("missing stack outputs: " + ", ".join(names))


@dataclass(frozen=True)
class Outputs:
    user_pool_id: str
    client_id: str
    graphql_url: str
    ws_url: str
    events_http_domain: str
    events_realtime_domain: str


@dataclass(frozen=True)
class Tokens:
    id_token: str
    access_token: str


def read_outputs(cloudformation: Any, stack: str) -> Outputs:
    stacks = cloudformation.describe_stacks(StackName=stack)["Stacks"]
    return _outputs(
        {item["OutputKey"]: str(item["OutputValue"]) for item in stacks[0].get("Outputs", [])}
    )


def read_outputs_file(path: Path) -> Outputs:
    """The `client_config` map written by `terragrunt output -json client_config`."""
    return _outputs(load_outputs_file(path))


def load_outputs_file(path: Path) -> dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {key: str(value) for key, value in data.items() if value}


def _outputs(values: dict[str, str]) -> Outputs:
    missing = [name for name in REQUIRED_OUTPUTS if not values.get(name)]
    if missing:
        raise MissingOutputs(missing)
    return Outputs(
        user_pool_id=values["UserPoolId"],
        client_id=values["UserPoolClientId"],
        graphql_url=values["GraphQlUrl"],
        ws_url=values["WebSocketUrl"],
        events_http_domain=values["EventsHttpDomain"],
        events_realtime_domain=values["EventsRealtimeDomain"],
    )


def generate_password() -> str:
    """Random password with the four character classes a pool policy can require (cryptographic generator)."""
    classes = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)
    characters = [secrets.choice(group) for group in classes]
    pool = "".join(classes)
    characters += [secrets.choice(pool) for _ in range(PASSWORD_LENGTH - len(characters))]
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


class TemporaryUser:
    """A user of the shared pool that lives for one run: create, make the password permanent, delete."""

    def __init__(self, cognito: Any, pool_id: str, masker: Masker) -> None:
        self._cognito = cognito
        self._pool_id = pool_id
        self.username = f"e2e-{uuid.uuid4().hex[:16]}@example.com"
        self.password = generate_password()
        self._attempted = False
        masker.add(self.username)
        masker.add(self.password)

    def create(self) -> None:
        self._attempted = True
        self._cognito.admin_create_user(
            UserPoolId=self._pool_id,
            Username=self.username,
            TemporaryPassword=generate_password(),
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": self.username},
                {"Name": "email_verified", "Value": "true"},
            ],
        )
        self._cognito.admin_set_user_password(
            UserPoolId=self._pool_id, Username=self.username, Password=self.password, Permanent=True
        )

    def delete(self) -> str | None:
        """Delete the user if a creation was attempted; return a description of the failure, or None."""
        if not self._attempted:
            return None
        try:
            self._cognito.admin_delete_user(UserPoolId=self._pool_id, Username=self.username)
        except Exception as error:  # noqa: BLE001 - reported by type and AWS code only
            if (
                getattr(error, "response", {}).get("Error", {}).get("Code")
                == "UserNotFoundException"
            ):
                return None
            return describe_error(error)
        return None

    def sign_in(self, client_id: str, masker: Masker) -> Tokens:
        result = self._cognito.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": self.username, "PASSWORD": self.password},
        )["AuthenticationResult"]
        tokens = Tokens(id_token=str(result["IdToken"]), access_token=str(result["AccessToken"]))
        masker.add(tokens.id_token)
        masker.add(tokens.access_token)
        return tokens

    def add_to_group(self, group: str) -> None:
        self._cognito.admin_add_user_to_group(
            UserPoolId=self._pool_id, Username=self.username, GroupName=group
        )


def group_exists(cognito: Any, pool_id: str, group: str) -> bool:
    try:
        cognito.get_group(UserPoolId=pool_id, GroupName=group)
    except Exception as error:
        if (
            getattr(error, "response", {}).get("Error", {}).get("Code")
            == "ResourceNotFoundException"
        ):
            return False
        raise
    return True


def log_messages(logs: Any, group: str, since_ms: int, pattern: str = "") -> list[str]:
    """Messages of a log group since a time (bounded number of pages)."""
    messages: list[str] = []
    token: str | None = None
    for _ in range(MAX_LOG_PAGES):
        arguments: dict[str, Any] = {"logGroupName": group, "startTime": since_ms}
        if pattern:
            arguments["filterPattern"] = pattern
        if token:
            arguments["nextToken"] = token
        page = logs.filter_log_events(**arguments)
        messages += [str(item["message"]) for item in page.get("events", [])]
        token = page.get("nextToken")
        if not token:
            break
    return messages


def poll(
    attempts: int, delay: float, sleep: Callable[[float], None], probe: Callable[[], T | None]
) -> T | None:
    """Call `probe` up to `attempts` times, sleeping between calls; the first non-None result wins."""
    for attempt in range(attempts):
        found = probe()
        if found is not None:
            return found
        if attempt < attempts - 1:
            sleep(delay)
    return None


def alarm_state(cloudwatch: Any, name: str) -> str | None:
    alarms = cloudwatch.describe_alarms(AlarmNames=[name]).get("MetricAlarms", [])
    return str(alarms[0]["StateValue"]) if alarms else None
