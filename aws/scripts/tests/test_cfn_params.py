"""Parameter list for the root stack: file values plus the run-time values, with nothing identifier-like in a file."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

import cfn_params
from iac_common import ScriptError, load_parameters

RUNTIME = {"CognitoUserPoolId": "us-east-2_ExamplePool", "WsDomainName": "wss.example.invalid"}


def test_build_merges_file_and_runtime_values() -> None:
    built = cfn_params.build_parameters({"EnvironmentType": "dev"}, RUNTIME)
    assert {"ParameterKey": "EnvironmentType", "ParameterValue": "dev"} in built
    assert {"ParameterKey": "WsDomainName", "ParameterValue": "wss.example.invalid"} in built
    assert len(built) == 3


def test_runtime_value_cannot_override_a_file_value() -> None:
    with pytest.raises(ScriptError, match="WsDomainName"):
        cfn_params.build_parameters({"WsDomainName": "x"}, RUNTIME)


def test_file_with_a_domain_like_value_is_refused() -> None:
    with pytest.raises(ScriptError, match="WsHost"):
        cfn_params.build_parameters({"WsHost": "ws.example.com"}, {})


@pytest.mark.parametrize(
    "value", ["123456789012", "arn:aws:iam::123456789012:role/x", "arn:aws:sns:::name", "arn:aws:iam::aws:policy/x"]
)
def test_file_with_an_id_is_refused(value: str) -> None:
    with pytest.raises(ScriptError):
        cfn_params.build_parameters({"Thing": value}, {})


def test_real_parameter_files_pass() -> None:
    for env in ("dev", "prod"):
        assert cfn_params.build_parameters(load_parameters(env), {})


def test_write_parameters_file_is_private_json(tmp_path: Path) -> None:
    target = tmp_path / "params.json"
    cfn_params.write_parameters_file(target, [{"ParameterKey": "A", "ParameterValue": "b"}])
    assert json.loads(target.read_text(encoding="utf-8")) == [{"ParameterKey": "A", "ParameterValue": "b"}]
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
