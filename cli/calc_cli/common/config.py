"""Local configuration under `~/.calc/` and stack output discovery."""

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

EXIT_TECHNICAL = 1
_OPTIONAL_OUTPUTS = {
    "websocket_url": "WebSocketUrl",
    "events_http_domain": "EventsHttpDomain",
    "events_realtime_domain": "EventsRealtimeDomain",
    "websocket_custom_url": "WebSocketCustomUrl",
}
_REQUIRED_OUTPUTS = {
    "region": "Region",
    "user_pool_id": "UserPoolId",
    "client_id": "UserPoolClientId",
    "graphql_url": "GraphQlUrl",
}


class CliError(Exception):
    """Technical failure shown to the user without a stack trace (exit code 1)."""


@dataclass(frozen=True)
class Config:
    region: str
    user_pool_id: str
    client_id: str
    graphql_url: str
    websocket_url: str | None = None
    events_http_domain: str | None = None
    events_realtime_domain: str | None = None
    websocket_custom_url: str | None = None


class CloudFormationClient(Protocol):
    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]: ...


class CalcHome:
    """The `~/.calc` folder; the base directory is injectable for tests."""

    def __init__(self, base: Path | None = None) -> None:
        self.directory = (base or Path.home()) / ".calc"

    @property
    def config_path(self) -> Path:
        return self.directory / "config.json"

    @property
    def tokens_path(self) -> Path:
        return self.directory / "tokens.json"

    def write_private(self, path: Path, content: dict[str, Any]) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(content, handle)
        path.chmod(0o600)

    def read_json(self, path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return data


def save_config(home: CalcHome, config: Config) -> None:
    """Store the config; tokens issued by another user pool (another environment) are discarded."""
    previous = home.read_json(home.config_path)
    if previous is not None and previous.get("user_pool_id") != config.user_pool_id:
        home.tokens_path.unlink(missing_ok=True)
    home.write_private(home.config_path, asdict(config))


def load_config(home: CalcHome) -> Config:
    data = home.read_json(home.config_path)
    if data is None:
        raise CliError("not configured; run 'calc configure' first")
    try:
        return Config(**data)
    except TypeError:
        raise CliError("config file is invalid; run 'calc configure' again") from None


def config_from_file(path: Path) -> Config:
    """The `client_config` map written by `terragrunt output -json client_config`."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise CliError("could not read the outputs file") from None
    if not isinstance(data, dict):
        raise CliError("the outputs file is not a map of outputs")
    outputs = {key: value for key, value in data.items() if isinstance(value, str) and value}
    return _config_from_outputs(outputs, "the outputs file")


def config_from_stack(client: CloudFormationClient, stack: str) -> Config:
    stacks = client.describe_stacks(StackName=stack)["Stacks"]
    outputs = {
        item["OutputKey"]: item["OutputValue"]
        for item in stacks[0].get("Outputs", [])
        if item.get("OutputValue")  # an empty value is the same as a missing output
    }
    return _config_from_outputs(outputs, f"stack {stack}")


def _config_from_outputs(outputs: dict[str, str], source: str) -> Config:
    missing = [key for key in _REQUIRED_OUTPUTS.values() if key not in outputs]
    if missing:
        raise CliError(f"{source} lacks outputs: {', '.join(missing)}")
    values = {field: outputs[key] for field, key in _REQUIRED_OUTPUTS.items()}
    values.update(
        {field: outputs[key] for field, key in _OPTIONAL_OUTPUTS.items() if key in outputs}
    )
    return Config(**values)
