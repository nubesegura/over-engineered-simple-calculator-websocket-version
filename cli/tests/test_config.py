import json
from typing import Any

import pytest

from calc_cli.common.config import (
    CalcHome,
    CliError,
    Config,
    config_from_file,
    config_from_stack,
    save_config,
)

STACK = "stk-useast2-oecalc-ws-dev"
REQUIRED = {
    "Region": "us-east-2",
    "UserPoolId": "pool-id",
    "UserPoolClientId": "public-client-id",
    "GraphQlUrl": "https://example.invalid/graphql",
}
OPTIONAL = {
    "WebSocketUrl": "wss://example.invalid/dev",
    "EventsHttpDomain": "events.example.invalid",
    "EventsRealtimeDomain": "events-rt.example.invalid",
}


class FakeStacks:
    def __init__(self, stacks: list[dict[str, Any]]) -> None:
        self.stacks = stacks
        self.names: list[str] = []

    def describe_stacks(self, **kwargs: Any) -> dict[str, Any]:
        self.names.append(kwargs["StackName"])
        return {"Stacks": self.stacks}


def stack_with(outputs: dict[str, str]) -> FakeStacks:
    listed = [{"OutputKey": key, "OutputValue": value} for key, value in outputs.items()]
    return FakeStacks([{"Outputs": listed}])


def test_all_outputs_are_read_including_the_custom_websocket_url() -> None:
    outputs = {**REQUIRED, **OPTIONAL, "WebSocketCustomUrl": "wss://wss.example.invalid"}
    client = stack_with(outputs)

    config = config_from_stack(client, STACK)

    assert client.names == [STACK]
    assert config == Config(
        region="us-east-2",
        user_pool_id="pool-id",
        client_id="public-client-id",
        graphql_url="https://example.invalid/graphql",
        websocket_url="wss://example.invalid/dev",
        events_http_domain="events.example.invalid",
        events_realtime_domain="events-rt.example.invalid",
        websocket_custom_url="wss://wss.example.invalid",
    )


def test_only_required_outputs_leave_the_optional_ones_empty() -> None:
    config = config_from_stack(stack_with(REQUIRED), STACK)

    assert config.websocket_url is None
    assert config.events_http_domain is None
    assert config.events_realtime_domain is None
    assert config.websocket_custom_url is None


def test_extra_outputs_are_ignored() -> None:
    config = config_from_stack(stack_with({**REQUIRED, "SomethingElse": "x"}), STACK)

    assert not hasattr(config, "something_else")
    assert "SomethingElse" not in json.dumps(config.__dict__)


@pytest.mark.parametrize("missing", list(REQUIRED))
def test_each_missing_required_output_is_named(missing: str) -> None:
    outputs = {key: value for key, value in REQUIRED.items() if key != missing}

    with pytest.raises(CliError, match=missing):
        config_from_stack(stack_with(outputs), STACK)


def test_all_missing_required_outputs_are_listed_and_no_value_is_printed() -> None:
    with pytest.raises(CliError) as raised:
        config_from_stack(stack_with({"WebSocketUrl": "wss://example.invalid/dev"}), STACK)

    message = str(raised.value)
    assert all(name in message for name in REQUIRED)
    assert "wss://" not in message


def test_an_empty_required_output_counts_as_missing() -> None:
    with pytest.raises(CliError, match="UserPoolId"):
        config_from_stack(stack_with({**REQUIRED, "UserPoolId": ""}), STACK)


def test_a_stack_without_any_output_is_refused() -> None:
    with pytest.raises(CliError, match="lacks outputs"):
        config_from_stack(FakeStacks([{}]), STACK)


def test_the_saved_config_is_private_and_holds_no_token(tmp_path: Any) -> None:
    home = CalcHome(tmp_path)

    save_config(home, config_from_stack(stack_with(REQUIRED), STACK))

    assert home.config_path.stat().st_mode & 0o777 == 0o600
    assert "token" not in home.config_path.read_text().lower()


def test_the_outputs_file_gives_the_same_config_as_the_stack(tmp_path: Any) -> None:
    outputs = {
        "Region": "us-east-2",
        "UserPoolId": "us-east-2_Fake12345",
        "UserPoolClientId": "fakeclient",
        "GraphQlUrl": "https://graphql.example.invalid",
        "WebSocketUrl": "wss://socket.example.invalid/dev",
    }
    path = tmp_path / "outputs.json"
    path.write_text(json.dumps(outputs))
    assert config_from_file(path) == config_from_stack(stack_with(outputs), "stk")
    del outputs["GraphQlUrl"]
    path.write_text(json.dumps(outputs))
    with pytest.raises(CliError, match="lacks outputs: GraphQlUrl"):
        config_from_file(path)
