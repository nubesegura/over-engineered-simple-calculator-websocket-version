"""Shared helpers: registry and parameter file loading, the AWS client factory and the command runner."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

import iac_common
from iac_common import ScriptError


def test_registry_lists_both_environments() -> None:
    registry = iac_common.load_registry()
    assert set(registry["environments"]) == {"dev", "prod"}
    assert registry["artifactsBucketParameter"].startswith("/")


def test_parameter_file_has_plain_strings() -> None:
    parameters = iac_common.load_parameters("dev")
    assert parameters["EnvironmentType"] == "dev"
    assert all(isinstance(value, str) for value in parameters.values())


def test_environment_is_closed() -> None:
    with pytest.raises(ScriptError):
        iac_common.load_parameters("staging")


def test_registry_must_be_json_object(tmp_path: Path) -> None:
    path = tmp_path / "stacks.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ScriptError):
        iac_common.load_registry(path)


def test_parameter_file_must_have_a_parameters_map(tmp_path: Path) -> None:
    registry = {"environments": {"dev": {"parameters": "p.json"}}}
    (tmp_path / "p.json").write_text(json.dumps({"Parameters": ["x"]}), encoding="utf-8")
    with pytest.raises(ScriptError):
        iac_common.load_parameters("dev", registry=registry, base=tmp_path)


def test_client_has_timeouts_and_retries() -> None:
    client = iac_common.aws_client("sts", "us-east-2")
    config = client.meta.config
    assert config.connect_timeout == iac_common.CONNECT_TIMEOUT_SECONDS
    assert config.read_timeout == iac_common.READ_TIMEOUT_SECONDS
    assert config.retries["total_max_attempts"] == iac_common.MAX_ATTEMPTS


def test_run_command_returns_output() -> None:
    result = iac_common.run_command([sys.executable, "-c", "print('ok')"], timeout=30)
    assert result.returncode == 0
    assert result.stdout.strip() == "ok"


def test_run_command_times_out() -> None:
    with pytest.raises(ScriptError):
        iac_common.run_command([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)


def test_run_command_missing_tool() -> None:
    with pytest.raises(ScriptError):
        iac_common.run_command(["definitely-not-a-tool-xyz"], timeout=5)


def client_error(code: object) -> ClientError:
    response: Any = {"Error": {"Code": code, "Message": "arn:aws:iam::123456789012:role/leak"}}
    return ClientError(response, "Op")


@pytest.mark.parametrize("code", ["AccessDenied", "ValidationError"])
def test_error_code_is_the_alphabetic_code(code: str) -> None:
    assert iac_common.aws_error_code(client_error(code)) == code


@pytest.mark.parametrize("code", ["", "Bad.Code", "has space", "arn:aws:x", "A" * 65, "Code1", None, 7])
def test_error_code_falls_back_to_the_class_name(code: object) -> None:
    assert iac_common.aws_error_code(client_error(code)) == "ClientError"


def test_error_code_of_a_botocore_error_is_the_class_name() -> None:
    assert iac_common.aws_error_code(EndpointConnectionError(endpoint_url="https://example.invalid")) == (
        "EndpointConnectionError"
    )


def test_error_code_without_an_error_section() -> None:
    assert iac_common.aws_error_code(ClientError({}, "Op")) == "ClientError"


class Pages:
    def __init__(self, pages: int, *, forever: bool = False) -> None:
        self.pages = pages
        self.forever = forever
        self.tokens: list[str | None] = []

    def __call__(self, *, Tag: str, Token: str | None = None) -> dict[str, object]:
        self.tokens.append(Token)
        index = len(self.tokens)
        more = self.forever or index < self.pages
        return {"Things": [f"{Tag}{index}"], **({"Next": "same" if self.forever else f"t{index}"} if more else {})}


def test_paginate_follows_the_tokens() -> None:
    pages = Pages(3)
    items = list(iac_common.paginate(pages, "Things", request="Token", response="Next", Tag="x"))
    assert items == ["x1", "x2", "x3"]
    assert pages.tokens == [None, "t1", "t2"]


def test_paginate_defaults_to_next_token() -> None:
    def call(**kwargs: object) -> dict[str, object]:
        return {"Things": [kwargs], "NextToken": "n"} if "NextToken" not in kwargs else {"Things": [kwargs]}

    assert list(iac_common.paginate(call, "Things", A=1)) == [{"A": 1}, {"A": 1, "NextToken": "n"}]


def test_paginate_fails_closed_when_the_listing_never_ends() -> None:
    pages = Pages(0, forever=True)
    with pytest.raises(iac_common.PageLimitError):
        list(iac_common.paginate(pages, "Things", request="Token", response="Next", max_pages=5, Tag="x"))
    assert len(pages.tokens) == 5


def test_paginate_lets_aws_errors_through() -> None:
    def call(**_: object) -> dict[str, object]:
        raise client_error("AccessDenied")

    with pytest.raises(ClientError):
        list(iac_common.paginate(call, "Things"))
