"""Destroy DEV: plan deletes nothing, the typed name is required, the order, bounded waits, no ``IAC_TOOL``."""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any

import pytest
from botocore.exceptions import ClientError

import cfn_destroy
from cfn_destroy import DestroyClients
from iac_common import load_registry
from mask import Masker

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/example-deploy"
ROOT_ID = f"arn:aws:cloudformation:us-east-2:{ACCOUNT}:stack/root/example-root-id"
REGISTRY = load_registry()
ROOT = REGISTRY["environments"]["dev"]["rootStack"]
REPOSITORY = REGISTRY["repository"]
ENVIRON = {"ROLE_ARN": ROLE_ARN, "AWS_ACCOUNT_ID": ACCOUNT, "IAC_TOOL": "terraform"}


def nested_id(name: str) -> str:
    return f"arn:aws:cloudformation:us-east-2:{ACCOUNT}:stack/{name}/example-nested-id"


def missing() -> ClientError:
    return ClientError({"Error": {"Code": "ValidationError", "Message": f"Stack with id {ROOT} does not exist"}}, "X")


@dataclass
class FakeCloudFormation:
    """A root stack with four nested stacks; ``statuses`` is the sequence of statuses after ``delete_stack``."""

    exists: bool = True
    protected: bool = False
    account: str = ACCOUNT
    statuses: list[str | None] = field(default_factory=lambda: ["DELETE_IN_PROGRESS", None])
    nested_left: bool = False
    calls: list[tuple[str, str]] = field(default_factory=list)
    resource_pages: bool = False

    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": self.account}

    def describe_stacks(self, StackName: str) -> dict[str, Any]:
        self.calls.append(("describe_stacks", StackName))
        if StackName.startswith("arn:"):
            if not self.nested_left:
                return {"Stacks": [{"StackStatus": "DELETE_COMPLETE"}]}
            return {"Stacks": [{"StackStatus": "DELETE_IN_PROGRESS"}]}
        deleted = ("delete_stack", ROOT) in self.calls
        if not self.exists or (deleted and not self.statuses):
            raise missing()
        if deleted:
            status = self.statuses.pop(0)
            if status is None:
                raise missing()
            return {"Stacks": [{"StackId": ROOT_ID, "StackStatus": status}]}
        return {
            "Stacks": [
                {"StackId": ROOT_ID, "StackStatus": "CREATE_COMPLETE", "EnableTerminationProtection": self.protected}
            ]
        }

    def list_stack_resources(self, StackName: str, NextToken: str | None = None) -> dict[str, Any]:
        self.calls.append(("list_stack_resources", StackName))
        items = [
            {
                "LogicalResourceId": name,
                "ResourceType": "AWS::CloudFormation::Stack",
                "PhysicalResourceId": nested_id(name),
            }
            for name in ("SecurityStack", "DataStack", "OpsStack", "ApiStack")
        ]
        items.append({"LogicalResourceId": "Other", "ResourceType": "AWS::SSM::Parameter", "PhysicalResourceId": "x"})
        if self.resource_pages and NextToken is None:
            return {"StackResourceSummaries": items[:2], "NextToken": "t"}
        return {"StackResourceSummaries": items[2:] if self.resource_pages else items}

    def delete_stack(self, StackName: str) -> None:
        self.calls.append(("delete_stack", StackName))

    def clients(self) -> DestroyClients:
        return DestroyClients(sts=self, cloudformation=self)

    def mutations(self) -> list[tuple[str, str]]:
        return [call for call in self.calls if call[0] == "delete_stack"]


def printed(text: str) -> str:
    """Output without the ``::add-mask::`` lines (those only reach the runner, which hides them)."""
    return "\n".join(line for line in text.splitlines() if not line.startswith("::add-mask::"))


def run(fake: FakeCloudFormation, *args: str, environ: dict[str, str] | None = None) -> tuple[int, str]:
    out = io.StringIO()
    code = cfn_destroy.main(
        list(args),
        environ=ENVIRON if environ is None else environ,
        clients=fake.clients(),
        out=out,
        sleep=lambda _: None,
    )
    return code, out.getvalue()


def test_plan_is_the_default_and_deletes_nothing() -> None:
    fake = FakeCloudFormation()
    code, text = run(fake)
    assert code == 0
    assert fake.mutations() == []
    assert "root stack: would be deleted" in text


def test_plan_lists_nested_stacks_in_delete_order() -> None:
    _, text = run(FakeCloudFormation(), "--mode", "plan")
    order = [line.split(":")[0] for line in text.splitlines() if line.endswith("would be deleted") and "Stack" in line]
    assert order == ["ApiStack", "OpsStack", "DataStack", "SecurityStack"]


def test_plan_follows_pagination() -> None:
    _, text = run(FakeCloudFormation(resource_pages=True))
    assert text.count("Stack: would be deleted") == 4


def test_plan_without_root_stack_reports_nothing_to_delete() -> None:
    code, text = run(FakeCloudFormation(exists=False))
    assert code == 0
    assert "not found" in text


def test_destroy_without_the_typed_name_is_refused_before_any_call() -> None:
    fake = FakeCloudFormation()
    code, text = run(fake, "--mode", "destroy")
    assert code == 1
    assert "CONFIRM_REPOSITORY" in text
    assert fake.calls == []


def test_destroy_with_a_wrong_name_is_refused_and_does_not_echo_it() -> None:
    fake = FakeCloudFormation()
    code, text = run(fake, "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": "wrong-name-typed"})
    assert code == 1
    assert "wrong-name-typed" not in text
    assert fake.mutations() == []


def test_destroy_deletes_only_the_root_stack_and_reports_the_order() -> None:
    fake = FakeCloudFormation()
    code, text = run(fake, "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY})
    assert code == 0
    assert fake.mutations() == [("delete_stack", ROOT)]
    assert [line.split(":")[0] for line in text.splitlines() if "deleted" in line] == [
        "ApiStack",
        "OpsStack",
        "DataStack",
        "SecurityStack",
        "root stack",
    ]


def test_destroy_never_prints_an_identifier() -> None:
    _, text = run(FakeCloudFormation(), "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY})
    assert ACCOUNT not in printed(text)
    assert "arn:" not in printed(text)


def test_destroy_without_root_stack_deletes_nothing() -> None:
    fake = FakeCloudFormation(exists=False)
    code, _ = run(fake, "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY})
    assert code == 0
    assert fake.mutations() == []


def test_termination_protection_stops_plan_and_destroy() -> None:
    fake = FakeCloudFormation(protected=True)
    code, text = run(fake, "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY})
    assert code == 1
    assert "termination protection" in text
    assert fake.mutations() == []


def test_delete_failed_is_an_error() -> None:
    code, text = run(
        FakeCloudFormation(statuses=["DELETE_FAILED"]),
        "--mode",
        "destroy",
        environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY},
    )
    assert code == 1
    assert "DELETE_FAILED" in text


def test_the_wait_is_bounded() -> None:
    fake = FakeCloudFormation(statuses=["DELETE_IN_PROGRESS"] * (cfn_destroy.MAX_POLLS + 5))
    code, text = run(fake, "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY})
    assert code == 1
    assert "did not finish" in text
    assert fake.calls.count(("describe_stacks", ROOT)) <= cfn_destroy.MAX_POLLS + 2


def test_a_surviving_nested_stack_is_an_error() -> None:
    code, text = run(
        FakeCloudFormation(nested_left=True), "--mode", "destroy", environ={**ENVIRON, "CONFIRM_REPOSITORY": REPOSITORY}
    )
    assert code == 1
    assert "ApiStack was not deleted" in text


def test_account_mismatch_stops_the_run_without_printing_ids() -> None:
    fake = FakeCloudFormation(account="999999999999")
    code, text = run(fake)
    assert code == 1
    assert "999999999999" not in printed(text)
    assert fake.mutations() == []


def test_missing_identity_variable_is_named() -> None:
    code, text = run(FakeCloudFormation(), environ={"ROLE_ARN": ROLE_ARN})
    assert code == 1
    assert "AWS_ACCOUNT_ID" in text


def test_iac_tool_is_not_read() -> None:
    code, _ = run(FakeCloudFormation(), environ={**ENVIRON, "IAC_TOOL": "anything-else"})
    assert code == 0


def test_only_dev_is_accepted() -> None:
    with pytest.raises(SystemExit):
        cfn_destroy.main(["--mode", "plan", "--env", "prod"], environ=ENVIRON, clients=FakeCloudFormation().clients())


def test_unexpected_aws_error_is_reported_with_its_code_only() -> None:
    class Denied(FakeCloudFormation):
        def describe_stacks(self, StackName: str) -> dict[str, Any]:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": ACCOUNT}}, "DescribeStacks")

    code, text = run(Denied())
    assert code == 1
    assert "AccessDenied" in text
    assert ACCOUNT not in printed(text)


def test_a_resource_listing_that_never_ends_stops_at_the_cap() -> None:
    class Endless:
        def list_stack_resources(self, **_: Any) -> dict[str, Any]:
            return {"StackResourceSummaries": [], "NextToken": "same"}

    with pytest.raises(cfn_destroy.DestroyError, match="listing did not end"):
        cfn_destroy._nested_stacks(Endless(), "root", ["ApiStack"], Masker(environ={}))
