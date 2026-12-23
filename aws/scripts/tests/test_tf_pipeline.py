"""Terraform path of the dev pipeline: plan check, unit runner, ownership of dev and the values of the units."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from botocore.exceptions import ClientError
from test_post_destroy_check import NAMES, REGISTRY, World

import ownership
import post_destroy_check
import tf_env
from front_checks import Clients, FrontCheckError, check_iac_tool
from iac_common import ScriptError

ACTION = Path(__file__).resolve().parents[3] / ".github" / "actions" / "tf-units"
ACCOUNT = "123456789012"
LAYER = "module.core_layer.aws_lambda_layer_version.this"
DEPLOYMENT = "module.websocket_api.aws_apigatewayv2_deployment.this"


def plan(actions: list[str], address: str = "aws_x.y", kind: str = "aws_x") -> str:
    change = {"change": {"actions": actions}, "address": address, "type": kind}
    return json.dumps({"format_version": "1.2", "resource_changes": [change]})


def check(tmp_path: Path, text: str, *, unit: str = "data", destroy: bool = False, allow: str = "") -> str:
    (tmp_path / "plan.json").write_text(text)
    (tmp_path / "allow.txt").write_text("# comment\n" + allow)
    command = ["jq", "-r", "--arg", "unit", unit, "--argjson", "destroy", json.dumps(destroy)]
    command += ["--rawfile", "allow", str(tmp_path / "allow.txt"), "-f", str(ACTION / "check.jq")]
    command.append(str(tmp_path / "plan.json"))
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout  # noqa: S603 - fixed arguments


@pytest.mark.parametrize("actions", [["delete"], ["delete", "create"], ["create", "delete"], ["forget"]])
def test_a_deploy_stops_a_delete_a_replace_and_a_forget(tmp_path: Path, actions: list[str]) -> None:
    assert check(tmp_path, plan(actions)).startswith("BLOCKED ")


@pytest.mark.parametrize(("unit", "address"), [("functions", LAYER), ("api", DEPLOYMENT)])
def test_only_the_two_replacements_always_pass(tmp_path: Path, unit: str, address: str) -> None:
    assert not check(tmp_path, plan(["delete", "create"], address), unit=unit).startswith("BLOCKED")
    assert check(tmp_path, plan(["delete"], address), unit=unit).startswith("BLOCKED")
    assert check(tmp_path, plan(["delete", "create"], address), unit="ops").startswith("BLOCKED")


def test_a_temporary_entry_is_exact_and_never_covers_data_key_or_apis(tmp_path: Path) -> None:
    entry = "api delete aws_x.y\n"
    assert not check(tmp_path, plan(["delete"]), unit="api", allow=entry).startswith("BLOCKED")
    assert check(tmp_path, plan(["delete", "create"]), unit="api", allow=entry).startswith("BLOCKED")
    for kind in ("aws_dynamodb_table", "aws_kms_key", "aws_apigatewayv2_api", "aws_appsync_api"):
        assert check(tmp_path, plan(["delete"], kind=kind), unit="api", allow=entry).startswith("BLOCKED")


def test_a_destroy_may_only_delete(tmp_path: Path) -> None:
    assert check(tmp_path, plan(["delete"]), destroy=True) == "delete aws_x.y aws_x\n"
    assert check(tmp_path, plan(["create"]), destroy=True).startswith("BLOCKED ")


STUB = """#!/usr/bin/env bash
echo "$(basename "$0") $* mocks=$TG_ALLOW_MOCKS destroy=$TG_DESTROY" >> "$CALLS"
unit="${2##*/}"
case "$*" in
  *" plan "*)
    echo "plan output"
    if [ -f "$PLANS/$unit.err" ]; then cat "$PLANS/$unit.err"; exit 1; fi ;;
  *" show "*) cat "$PLANS/$unit.json" ;;
  *" apply "*) echo "Outputs: arn = arn:aws:sns:us-east-2:123456789012:hidden-topic" ;;
  *" output "*) echo '{}' ;;
esac
"""


def run_units(tmp_path: Path, units: str, mode: str, plans: dict[str, str]) -> tuple[int, list[str], str]:
    """The script of the action with stub terragrunt and aws; returns the exit code, the calls and the log."""
    script = yaml.safe_load((ACTION / "action.yml").read_text())["runs"]["steps"][0]["run"]
    tools = tmp_path / "bin"
    packages = tmp_path / "packages"
    for folder in (tools, packages, tmp_path / "plans"):
        folder.mkdir(exist_ok=True)
    for name in ("terragrunt", "aws"):
        (tools / name).write_text(STUB)
        (tools / name).chmod(0o755)
    for name in ("core", "calculate", "authorizer", "handler", "ops-publisher"):
        (packages / f"{name}.zip").write_text(name)
    for unit, text in plans.items():
        (tmp_path / "plans" / f"{unit}.json").write_text(text)
    calls = tmp_path / "calls"
    calls.write_text("")
    env = {
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "CALLS": str(calls),
        "PLANS": str(tmp_path / "plans"),
        "UNITS": units,
        "MODE": mode,
        "CHECK": str(ACTION / "check.jq"),
        "ALLOWED": str(ACTION / "allowed-changes.txt"),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "TG_PACKAGES_DIR": str(packages),
        "TG_ARTIFACT_BUCKET": "bucket",
        "TG_ALLOW_MOCKS": "true",  # the script decides, not the caller
    }
    result = subprocess.run(  # noqa: S603 - the script of this repository
        ["bash", "-c", script],  # noqa: S607
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    return result.returncode, calls.read_text().splitlines(), result.stdout + result.stderr


def test_a_deploy_applies_the_checked_plan_without_mocks_after_the_upload(tmp_path: Path) -> None:
    code, calls, log = run_units(
        tmp_path, "functions api", "deploy", {u: plan(["create"]) for u in ("functions", "api")}
    )
    assert code == 0
    assert all("mocks=false destroy=false" in line for line in calls)
    verbs = [("upload" if line.startswith("aws ") else line.split()[4]) for line in calls]
    assert verbs == ["plan", "show", *["upload"] * 5, "apply", "plan", "show", "apply", "output"]
    assert ACCOUNT not in log  # the apply output stays in a file on the runner


def test_a_blocked_plan_stops_before_any_write(tmp_path: Path) -> None:
    code, calls, _ = run_units(tmp_path, "functions api", "deploy", {"functions": plan(["delete"])})
    assert code == 1
    assert [line.split()[4] for line in calls] == ["plan", "show"]


def test_api_ids_are_hidden_in_the_error_lines(tmp_path: Path) -> None:
    ids = ("a1b2c3d4e5", "abcdefghij", "abcdefghij1234567890klmnop")
    (tmp_path / "plans").mkdir()
    message = f"Error: permission denied for {ids[0]}, API ({ids[1]}) and {ids[2]}\n"
    (tmp_path / "plans" / "api.err").write_text(message)
    code, _, log = run_units(tmp_path, "api", "deploy", {})
    assert code == 1 and "permission denied" in log
    assert not [value for value in ids if value in log]


def test_a_review_applies_and_uploads_nothing(tmp_path: Path) -> None:
    code, calls, _ = run_units(tmp_path, "functions", "review-only", {"functions": plan(["create"])})
    assert code == 0 and len(calls) == 2 and all("mocks=true destroy=false" in line for line in calls)


def test_a_destroy_uses_mocks_and_skips_a_unit_with_nothing_to_delete(tmp_path: Path) -> None:
    empty = json.dumps({"format_version": "1.2", "resource_changes": []})
    code, calls, _ = run_units(tmp_path, "api data", "destroy", {"api": empty, "data": plan(["delete"])})
    assert code == 0 and all("mocks=true destroy=true" in line for line in calls)
    assert [line.split()[2].rsplit("/", 1)[-1] for line in calls if " apply " in line] == ["data"]
    code, calls, _ = run_units(tmp_path, "data", "destroy-plan", {"data": plan(["delete"])})
    assert code == 0 and not [line for line in calls if " apply " in line]


class Stacks(World):
    def describe_stacks(self, StackName: str) -> dict[str, Any]:
        if StackName in self.stacks:
            return {"Stacks": [{"StackStatus": "ROLLBACK_COMPLETE"}]}
        message = f"Stack with id {StackName} does not exist"
        raise ClientError({"Error": {"Code": "ValidationError", "Message": message}}, "DescribeStacks")


def owner(world: Stacks, tool: str, action: str, mode: str = "deploy") -> str:
    return ownership.check_ownership(tool, action, mode, clients=world.clients(), registry=REGISTRY)


def test_the_tool_that_does_not_own_dev_stops() -> None:
    root = REGISTRY["environments"]["dev"]["rootStack"]
    cfn_owns, tf_owns, empty = Stacks(stacks={root}), Stacks(aliases=[NAMES["kmsAliases"][0]]), Stacks()
    for action in ("deploy", "destroy"):
        with pytest.raises(ScriptError, match="CloudFormation owns dev"):
            owner(cfn_owns, "terraform", action, "destroy")
        with pytest.raises(ScriptError, match="Terraform owns dev"):
            owner(tf_owns, "cloudformation", action)
        assert owner(cfn_owns, "cloudformation", action) == owner(tf_owns, "terraform", action) == ""
        assert owner(empty, "cloudformation", action) == owner(empty, "terraform", action) == ""
    assert "review only" in owner(cfn_owns, "terraform", "deploy", "review-only")


def test_prod_has_no_ownership_check() -> None:
    assert ownership.main(["--action", "deploy"], environ={"TARGET": "prod"}, out=io.StringIO()) == 0


def test_terraform_is_refused_outside_dev() -> None:
    check_iac_tool({"IAC_TOOL": "terraform"}, "dev", "terraform")
    for environ, env in (({"IAC_TOOL": "terraform"}, "prod"), ({}, "dev")):
        with pytest.raises(FrontCheckError):
            check_iac_tool(environ, env, "terraform")


class Ssm:
    def get_parameter(self, Name: str) -> dict[str, Any]:
        return {"Parameter": {"Value": f"value-of-{Name.split('/')[3]}"}}


def test_the_destroy_values_are_masked_before_they_reach_the_environment(tmp_path: Path) -> None:
    names = ("SUPPORT_EMAIL", "COGNITO_USER_POOL_ID", "COGNITO_APP_CLIENT_ID", "COGNITO_PUBLIC_APP_CLIENT_ID")
    environ = {name: name.lower() for name in names}
    environ |= {"IAC_TOOL": "terraform", "GITHUB_ENV": str(tmp_path / "env")}
    out = io.StringIO()
    clients = Clients(sts=None, ssm=Ssm(), acm=None, apigateway=None)
    assert tf_env.main(["--mode", "destroy"], environ=environ, clients=clients, out=out) == 0
    lines = (tmp_path / "env").read_text().splitlines()
    assert [line.split("=")[0] for line in lines] == ["TG_ARTIFACT_BUCKET", "TG_STATE_BUCKET"]
    assert all(f"::add-mask::{line.split('=')[1]}" in out.getvalue() for line in lines)


def test_the_leftover_check_repeats_while_something_is_left() -> None:
    waits: list[float] = []
    world = Stacks(layers={NAMES["layers"][0]})

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        world.layers.clear()

    environ = {"ROLE_ARN": f"arn:aws:iam::{ACCOUNT}:role/x", "AWS_ACCOUNT_ID": ACCOUNT}
    code = post_destroy_check.main(
        ["--retries", "2"], environ=environ, clients=world.clients(), out=io.StringIO(), sleep=sleep
    )
    assert code == 0 and waits == [60.0]
