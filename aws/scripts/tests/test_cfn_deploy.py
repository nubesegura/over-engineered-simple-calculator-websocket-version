"""Deploy orchestration with fakes only: order, mode stops, guard and integrity refusals, prod hardening, masking.

Nothing here calls AWS, ``sam`` or the network. Identifiers are fake values; the tests assert that none of them
reaches the printed output or the job summary.
"""

from __future__ import annotations

import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError

import cfn_deploy
import cfn_package
import front_checks
from cfn_deploy import Hooks, Services
from front_checks import Clients
from iac_common import CLOUDFORMATION_DIR, ScriptError
from mask import Masker
from smoke_test import SmokeTestError, TransportError

FIXTURES = Path(__file__).parent / "fixtures" / "changesets"
ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/example-deploy"
BUCKET = "example-artifacts-bucket"
CERT_ARN = f"arn:aws:acm:us-east-2:{ACCOUNT}:certificate/00000000-0000-0000-0000-000000000000"
HOST = "wss.example.invalid"
CW_ROLE = f"arn:aws:iam::{ACCOUNT}:role/example-apigw-logs"
POOL = "us-east-2_ExamplePool"
WEB = "examplewebclient000001"
PUBLIC = "examplecliclient000002"
EMAIL = "ops@example.invalid"
WS_URL = "wss://exampleapi1.execute-api.us-east-2.amazonaws.com/dev"
NESTED_ARN = f"arn:aws:cloudformation:us-east-2:{ACCOUNT}:stack/nested-{{}}/00000000"
SECRETS = (ACCOUNT, ROLE_ARN, BUCKET, CERT_ARN, HOST, CW_ROLE, POOL, WEB, PUBLIC, EMAIL, "exampleapi1")
PREFIX = "over-engineered-simple-calculator-websocket-version"
NOTICE = "alert subscription will be replaced: the owner must confirm the new subscription"
NESTED = ("SecurityStack", "DataStack", "OpsStack", "ApiStack")
ROOT_CS = "deploy-77-1"
ENVIRON = {
    "IAC_TOOL": "cloudformation",
    "ROLE_ARN": ROLE_ARN,
    "AWS_ACCOUNT_ID": ACCOUNT,
    "SUPPORT_EMAIL": EMAIL,
    "COGNITO_USER_POOL_ID": POOL,
    "COGNITO_APP_CLIENT_ID": WEB,
    "COGNITO_PUBLIC_APP_CLIENT_ID": PUBLIC,
    "GITHUB_RUN_ID": "77",
    "GITHUB_RUN_ATTEMPT": "1",
}


def client_error(code: str, message: str = "boom") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, "Operation")


def child_body(logical: str) -> str:
    return (
        f"Description: {logical}\nResources:\n  Fn:\n    Type: AWS::Serverless::Function\n    Properties:\n"
        f"      CodeUri: s3://{BUCKET}/{PREFIX}/dev/{logical}\n"
    )


class FakeS3:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def get_object(self, Bucket: str, Key: str) -> dict[str, Any]:
        self.events.append("s3.get_object")
        logical = Key.rsplit("/", 1)[1].removesuffix(".template")
        return {"Body": io.BytesIO(child_body(logical).encode("utf-8"))}


@dataclass
class FakeCfn:
    """In-memory CloudFormation: one root stack with nested stacks, change sets served from the guard fixtures."""

    events: list[str]
    fixture: str = "first_create"
    stacks: dict[str, dict[str, Any]] = field(default_factory=dict)
    root_status: str | None = None
    change_set_status: list[str] = field(default_factory=list)
    status_reason: str = ""
    outputs: dict[str, str] = field(default_factory=dict)
    nested_policies: dict[str, str] = field(default_factory=dict)
    set_policy_error: Exception | None = None
    readback: dict[str, str] = field(default_factory=dict)
    changed_child: str = ""
    final_status: str = "COMPLETE"
    in_progress_polls: int = 1
    termination_protected: bool = False
    deleted_change_sets: list[str] = field(default_factory=list)
    deleted_stacks: list[str] = field(default_factory=list)
    created: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        document = json.loads((FIXTURES / f"{self.fixture}.json").read_text(encoding="utf-8"))
        self.sets: dict[str, list[dict[str, Any]]] = {ROOT_CS: document["root"], **document["nested"]}

    def describe_stacks(self, StackName: str) -> dict[str, Any]:
        self.events.append("describe_stacks")
        if self.root_status is None:
            raise client_error("ValidationError", f"Stack with id {StackName} does not exist")
        status = self.root_status
        if status.endswith("_IN_PROGRESS") and self.in_progress_polls <= 0:
            status = self.final_status
        elif status.endswith("_IN_PROGRESS"):
            self.in_progress_polls -= 1
        self.root_status = status if not status.endswith("_IN_PROGRESS") else self.root_status
        outputs = [{"OutputKey": key, "OutputValue": value} for key, value in self.outputs.items()]
        return {
            "Stacks": [
                {"StackStatus": status, "Outputs": outputs, "EnableTerminationProtection": self.termination_protected}
            ]
        }

    def create_change_set(self, **arguments: Any) -> None:
        self.events.append("create_change_set")
        self.created = arguments
        if arguments["ChangeSetType"] == "CREATE":
            self.root_status = "REVIEW_IN_PROGRESS"

    def describe_change_set(
        self, ChangeSetName: str, StackName: str | None = None, NextToken: str = "0"
    ) -> dict[str, Any]:
        self.events.append(f"describe_change_set:{ChangeSetName}")
        if ChangeSetName not in self.sets:
            raise client_error("ChangeSetNotFound")
        status = self.change_set_status.pop(0) if self.change_set_status else "CREATE_COMPLETE"
        return {"Status": status, "StatusReason": self.status_reason, "Changes": self.sets[ChangeSetName]}

    def get_template(self, ChangeSetName: str, TemplateStage: str) -> dict[str, Any]:
        self.events.append("get_template")
        logical = ChangeSetName.removeprefix("nested-")
        return {"TemplateBody": child_body(logical) + self.changed_child}

    def delete_change_set(self, StackName: str, ChangeSetName: str) -> None:
        self.events.append("delete_change_set")
        self.deleted_change_sets.append(ChangeSetName)

    def delete_stack(self, StackName: str) -> None:
        self.events.append("delete_stack")
        self.deleted_stacks.append(StackName)
        self.root_status = None

    def execute_change_set(self, StackName: str, ChangeSetName: str) -> None:
        self.events.append("execute_change_set")
        self.root_status = "CREATE_IN_PROGRESS" if self.root_status == "REVIEW_IN_PROGRESS" else "UPDATE_IN_PROGRESS"
        self.final_status = ("CREATE" if self.root_status.startswith("CREATE") else "UPDATE") + "_COMPLETE"
        if self.final_status == "CREATE_COMPLETE" and self.final_override:
            self.final_status = self.final_override

    final_override: str = ""

    def update_termination_protection(self, StackName: str, EnableTerminationProtection: bool) -> None:
        self.events.append("update_termination_protection")
        self.termination_protected = EnableTerminationProtection

    def list_stack_resources(self, StackName: str, NextToken: str | None = None) -> dict[str, Any]:
        self.events.append("list_stack_resources")
        items = [
            {
                "LogicalResourceId": logical,
                "ResourceType": "AWS::CloudFormation::Stack",
                "PhysicalResourceId": NESTED_ARN.format(logical),
            }
            for logical in NESTED
        ]
        items.append({"LogicalResourceId": "Other", "ResourceType": "AWS::SNS::Topic", "PhysicalResourceId": "x"})
        if NextToken is None:
            return {"StackResourceSummaries": items[:2], "NextToken": "page2"}
        return {"StackResourceSummaries": items[2:]}

    def set_stack_policy(self, StackName: str, StackPolicyBody: str) -> None:
        self.events.append("set_stack_policy")
        if self.set_policy_error:
            raise self.set_policy_error
        self.nested_policies[StackName] = StackPolicyBody

    def get_stack_policy(self, StackName: str) -> dict[str, str]:
        self.events.append("get_stack_policy")
        return {"StackPolicyBody": self.readback.get(StackName, self.nested_policies.get(StackName, ""))}


@dataclass
class FakeFront:
    """The four front-check clients; every call is recorded in the shared event list."""

    events: list[str]
    certificate: dict[str, Any] = field(default_factory=lambda: {"Status": "ISSUED", "DomainName": HOST})

    def get_caller_identity(self) -> dict[str, str]:
        self.events.append("front")
        return {"Account": ACCOUNT}

    def get_parameter(self, Name: str) -> dict[str, Any]:
        values = {"/addons/org/sam-artifacts/bucket-name": BUCKET, "/oecalc/dev/ws-certificate-arn": CERT_ARN}
        return {"Parameter": {"Value": values[Name]}}

    def describe_certificate(self, CertificateArn: str) -> dict[str, Any]:
        return {"Certificate": self.certificate}

    def get_account(self) -> dict[str, Any]:
        return {"cloudwatchRoleArn": CW_ROLE}


def dev_outputs() -> dict[str, str]:
    return {
        "Region": "us-east-2",
        "UserPoolId": POOL,
        "UserPoolClientId": PUBLIC,
        "GraphQlUrl": "https://examplegql1.example.invalid/graphql",
        "WebSocketUrl": WS_URL,
        "WebSocketCustomUrl": f"wss://{HOST}",
        "EventsHttpDomain": "exampleevents1.example.invalid",
        "EventsRealtimeDomain": "exampleevents1-rt.example.invalid",
    }


class Probe:
    def __init__(self, events: list[str], *answers: int | Exception) -> None:
        self.events = events
        self.answers = list(answers) or [403]
        self.urls: list[str] = []

    def __call__(self, url: str) -> int:
        self.events.append("probe")
        self.urls.append(url)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer


@dataclass
class Harness:
    events: list[str]
    cfn: FakeCfn
    front: FakeFront
    probe: Probe
    masker: Masker
    marker_out: io.StringIO
    summary: Path
    environ: dict[str, str]
    work: Path
    reported: list[str] = field(default_factory=list)

    def hooks(self) -> Hooks:
        def build() -> Path:
            self.events.append("build")
            return self.work

        def package(env: str, *, bucket: str, work_dir: Path, masker: Masker) -> cfn_package.PackageResult:
            self.events.append("package")
            assert bucket == BUCKET
            lines = ["Resources:"]
            for logical in NESTED:
                lines += [
                    f"  {logical}:",
                    "    Type: AWS::CloudFormation::Stack",
                    "    Properties:",
                    f"      TemplateURL: s3://{BUCKET}/{PREFIX}/dev/{logical}.template",
                ]
            path = work_dir / "packaged.yaml"
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return cfn_package.PackageResult(path)

        return Hooks(build=build, package=package, probe=self.probe, sleep=lambda _: None)

    def run(self, env: str = "dev", mode: str = "deploy") -> None:
        services = Services(
            front=Clients(sts=self.front, ssm=self.front, acm=self.front, apigateway=self.front),
            cfn=self.cfn,
            s3=FakeS3(self.events),
        )
        report = cfn_deploy._make_report(self.masker, self.environ)
        cfn_deploy.deploy(
            env, mode, environ=self.environ, services=services, masker=self.masker, report=report, hooks=self.hooks()
        )

    def summary_text(self) -> str:
        return self.summary.read_text(encoding="utf-8") if self.summary.exists() else ""

    def first(self, event: str) -> int:
        return self.events.index(event)


@pytest.fixture
def harness(tmp_path: Path) -> Harness:
    events: list[str] = []
    summary = tmp_path / "summary.md"
    environ = {**ENVIRON, "GITHUB_STEP_SUMMARY": str(summary)}
    marker_out = io.StringIO()
    cfn = FakeCfn(events, outputs=dev_outputs())
    return Harness(
        events=events,
        cfn=cfn,
        front=FakeFront(events),
        probe=Probe(events),
        masker=Masker(out=marker_out, environ=environ),
        marker_out=marker_out,
        summary=summary,
        environ=environ,
        work=tmp_path,
    )


def shown(output: str) -> str:
    """The output without the ``::add-mask::`` commands, which carry the values on purpose (the runner hides them)."""
    return "".join(line for line in output.splitlines(keepends=True) if not line.startswith("::add-mask::"))


def assert_no_identifier(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    printed = shown(capsys.readouterr().out) + harness.summary_text()
    for secret in SECRETS:
        assert secret not in printed


def test_deploy_runs_the_steps_in_the_required_order(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    harness.run()
    names = harness.events
    order = [
        "front",
        "build",
        "package",
        "create_change_set",
        f"describe_change_set:{ROOT_CS}",
        "get_template",
        "execute_change_set",
        "probe",
        "set_stack_policy",
    ]
    positions = [names.index(name) for name in order]
    assert positions == sorted(positions)
    assert names.index("describe_change_set:nested-DataStack") < names.index("get_template")
    assert names.index("s3.get_object") < names.index("execute_change_set")
    assert names.count("execute_change_set") == 1
    assert harness.probe.urls == [WS_URL]
    assert_no_identifier(harness, capsys)


def test_deploy_passes_parameters_tags_and_nested_stacks_to_the_change_set(harness: Harness) -> None:
    harness.run()
    created = harness.cfn.created
    parameters = {item["ParameterKey"]: item["ParameterValue"] for item in created["Parameters"]}
    assert created["IncludeNestedStacks"] is True
    assert created["ChangeSetType"] == "CREATE"
    assert created["ChangeSetName"] == ROOT_CS
    assert "CAPABILITY_AUTO_EXPAND" in created["Capabilities"]
    assert parameters["EnvironmentType"] == "dev"
    assert parameters["WsCertificateArn"] == CERT_ARN
    assert parameters["WsDomainName"] == HOST
    assert parameters["ApiGatewayCloudWatchRoleArn"] == CW_ROLE
    assert parameters["SupportEmail"] == EMAIL
    assert {tag["Key"] for tag in created["Tags"]} >= {"repo-name", "env-type"}
    assert "Resources" in created["TemplateBody"]


def test_an_update_uses_an_update_change_set(harness: Harness) -> None:
    harness.cfn.root_status = "UPDATE_COMPLETE"
    harness.cfn.fixture = "layer_change"
    harness.cfn.__post_init__()
    harness.run()
    assert harness.cfn.created["ChangeSetType"] == "UPDATE"


def test_the_front_checks_run_before_anything_else_and_a_failure_stops_the_run(harness: Harness) -> None:
    harness.environ["COGNITO_APP_CLIENT_ID"] = ""
    with pytest.raises(ScriptError, match="COGNITO_APP_CLIENT_ID"):
        harness.run()
    assert harness.events == []


@pytest.mark.parametrize("mode", ["review-only", "evidence"])
def test_review_modes_stop_after_the_checks(harness: Harness, mode: str, capsys: pytest.CaptureFixture[str]) -> None:
    harness.run(mode=mode)
    assert "execute_change_set" not in harness.events
    assert "probe" not in harness.events
    assert "set_stack_policy" not in harness.events
    assert harness.cfn.deleted_change_sets == [ROOT_CS]
    assert harness.cfn.deleted_stacks == ["stk-useast2-oecalc-ws-dev"]
    summary = harness.summary_text()
    assert "guard passed, integrity check passed" in summary
    assert f"{mode}: change set deleted, nothing executed" in summary
    assert "Add ApiStack AWS::CloudFormation::Stack" in summary
    assert "AlertsEmailSubscription in the change set: yes (Add, replacement=-)" in summary
    assert_no_identifier(harness, capsys)


def test_a_review_of_an_existing_stack_keeps_the_stack(harness: Harness) -> None:
    harness.cfn.root_status = "UPDATE_COMPLETE"
    harness.cfn.fixture = "layer_change"
    harness.cfn.__post_init__()
    harness.run(mode="review-only")
    assert harness.cfn.deleted_stacks == []
    assert "AlertsEmailSubscription in the change set: no" in harness.summary_text()


def test_review_only_is_refused_for_prod_before_any_call(harness: Harness) -> None:
    with pytest.raises(ScriptError, match="review-only is only available for dev"):
        harness.run(env="prod", mode="review-only")
    assert harness.events == []


def test_evidence_is_accepted_for_prod_and_executes_nothing(harness: Harness) -> None:
    harness.run(env="prod", mode="evidence")
    assert "execute_change_set" not in harness.events
    assert "update_termination_protection" not in harness.events
    assert harness.cfn.created["StackName"] == "stk-useast2-oecalc-ws-prod"


@pytest.mark.parametrize(("env", "mode"), [("staging", "deploy"), ("dev", "apply")])
def test_unknown_environment_or_mode_is_refused(harness: Harness, env: str, mode: str) -> None:
    with pytest.raises(ScriptError):
        harness.run(env=env, mode=mode)
    assert harness.events == []


def test_the_guard_refusal_stops_before_execution_and_deletes_the_change_set(harness: Harness) -> None:
    harness.cfn.fixture = "table_replacement"
    harness.cfn.__post_init__()
    with pytest.raises(ScriptError, match="the change set guard refused the deploy") as caught:
        harness.run()
    assert "DataStack/HistoryTable" in str(caught.value)
    assert "execute_change_set" not in harness.events
    assert "get_template" not in harness.events
    assert ROOT_CS in harness.cfn.deleted_change_sets


def test_the_notice_of_a_replaced_subscription_is_printed_without_an_address(
    harness: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    harness.cfn.root_status = "UPDATE_COMPLETE"
    harness.cfn.fixture = "email_change"
    harness.cfn.__post_init__()
    harness.run(mode="evidence")
    printed = capsys.readouterr().out
    assert printed.count(NOTICE) == 1
    assert NOTICE in harness.summary_text()
    assert "AlertsEmailSubscription in the change set: yes (Modify, replacement=True)" in harness.summary_text()
    assert EMAIL not in printed


def test_a_changed_nested_template_is_refused_and_nothing_is_executed(harness: Harness) -> None:
    harness.cfn.changed_child = "# tampered\nExtra: 1\n"
    with pytest.raises(cfn_package.IntegrityError, match="differs from the upload"):
        harness.run()
    assert "execute_change_set" not in harness.events
    assert ROOT_CS in harness.cfn.deleted_change_sets


def test_an_empty_change_set_executes_nothing(harness: Harness) -> None:
    harness.cfn.root_status = "UPDATE_COMPLETE"
    harness.cfn.change_set_status = ["FAILED"]
    harness.cfn.status_reason = "The submitted information didn't contain changes."
    harness.run(mode="review-only")
    assert "execute_change_set" not in harness.events
    assert harness.cfn.deleted_change_sets == [ROOT_CS]
    assert "no changes" in harness.summary_text()
    assert "AlertsEmailSubscription in the change set: no" in harness.summary_text()


def test_a_deploy_with_no_changes_skips_everything_after_the_change_set(harness: Harness) -> None:
    harness.cfn.root_status = "UPDATE_COMPLETE"
    harness.cfn.change_set_status = ["FAILED"]
    harness.cfn.status_reason = "No updates are to be performed."
    harness.run()
    assert "probe" not in harness.events
    assert "execute_change_set" not in harness.events


def test_a_failed_change_set_is_deleted_and_reported(harness: Harness) -> None:
    harness.cfn.change_set_status = ["FAILED"]
    harness.cfn.status_reason = f"Template error in {BUCKET}"
    with pytest.raises(ScriptError, match="the change set failed") as caught:
        harness.run()
    assert BUCKET not in str(caught.value)
    assert harness.cfn.deleted_change_sets == [ROOT_CS]


def test_waiting_for_the_change_set_is_bounded(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cfn_deploy, "MAX_POLLS", 3)
    harness.cfn.change_set_status = ["CREATE_PENDING"] * 10
    with pytest.raises(ScriptError, match="timed out waiting for the change set"):
        harness.run()
    assert harness.events.count(f"describe_change_set:{ROOT_CS}") == 3


def test_waiting_for_the_stack_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    cfn = FakeCfn(events, root_status="UPDATE_IN_PROGRESS", in_progress_polls=100)
    monkeypatch.setattr(cfn_deploy, "MAX_POLLS", 4)
    with pytest.raises(ScriptError, match="timed out waiting for the stack"):
        cfn_deploy.wait_stack(cfn, "root", frozenset({"UPDATE_COMPLETE"}), lambda _: None)
    assert events.count("describe_stacks") == 4


def test_a_stack_that_ends_in_rollback_fails_the_deploy(harness: Harness) -> None:
    harness.cfn.final_override = "ROLLBACK_COMPLETE"
    with pytest.raises(ScriptError, match="the stack ended in ROLLBACK_COMPLETE"):
        harness.run()
    assert "probe" not in harness.events


@pytest.mark.parametrize("status", ["ROLLBACK_COMPLETE", "UPDATE_IN_PROGRESS", "DELETE_FAILED"])
def test_a_stack_in_a_bad_state_is_not_deployed(harness: Harness, status: str) -> None:
    harness.cfn.root_status = status
    with pytest.raises(ScriptError, match=f"the root stack is in {status}"):
        harness.run()
    assert "create_change_set" not in harness.events


def test_a_status_read_error_is_reported_by_code(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(StackName: str) -> dict[str, Any]:
        raise client_error("AccessDenied", ACCOUNT)

    monkeypatch.setattr(harness.cfn, "describe_stacks", broken)
    with pytest.raises(ScriptError, match=r"cannot read the stack status \(AccessDenied\)") as caught:
        harness.run()
    assert ACCOUNT not in str(caught.value)


def test_a_create_change_set_error_is_reported_by_code(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(**_: Any) -> None:
        raise client_error("LimitExceeded", BUCKET)

    monkeypatch.setattr(harness.cfn, "create_change_set", broken)
    with pytest.raises(ScriptError, match=r"cannot create the change set \(LimitExceeded\)"):
        harness.run()


def test_the_smoke_test_retries_the_first_handshake_then_passes(harness: Harness) -> None:
    harness.probe = Probe(harness.events, TransportError("SSLError"), TransportError("SSLError"), 401)
    harness.run()
    assert harness.events.count("probe") == 3
    assert harness.events.index("probe") < harness.events.index("set_stack_policy")


def test_a_smoke_test_failure_stops_before_the_nested_policy_check(harness: Harness) -> None:
    harness.probe = Probe(harness.events, 200)
    with pytest.raises(SmokeTestError):
        harness.run()
    assert "set_stack_policy" not in harness.events


def test_outputs_are_masked_before_the_smoke_test_and_a_missing_one_fails(harness: Harness) -> None:
    del harness.cfn.outputs["EventsHttpDomain"]
    with pytest.raises(ScriptError, match="lacks the outputs: EventsHttpDomain"):
        harness.run()
    assert f"::add-mask::{WS_URL}" in harness.marker_out.getvalue()
    assert "probe" not in harness.events


def test_the_region_output_is_not_masked(harness: Harness) -> None:
    harness.run()
    assert "::add-mask::us-east-2\n" not in harness.marker_out.getvalue()


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("UserPoolId", "us-east-2_Other", "UserPoolId differs"),
        ("UserPoolClientId", "otherclient", "UserPoolClientId differs"),
        ("WebSocketCustomUrl", "wss://other.example.invalid", "WebSocketCustomUrl differs"),
    ],
)
def test_outputs_must_match_the_configuration(harness: Harness, key: str, value: str, message: str) -> None:
    harness.cfn.outputs[key] = value
    with pytest.raises(ScriptError, match=message):
        harness.run()
    assert "probe" not in harness.events


def test_the_custom_url_is_not_required_without_a_custom_domain(harness: Harness) -> None:
    harness.probe = Probe(harness.events, 401)
    harness.run(env="prod", mode="deploy")
    assert "execute_change_set" in harness.events


def test_a_dev_deploy_ends_with_the_nested_policy_rehearsal(harness: Harness) -> None:
    harness.run()
    policies = harness.cfn.nested_policies
    assert len(policies) == 2
    assert all(json.loads(body)["Statement"][0]["Effect"] == "Allow" for body in policies.values())
    assert "termination_protection" not in " ".join(harness.events)


def test_a_prod_deploy_hardens_the_stacks_and_reads_the_policies_back(harness: Harness) -> None:
    harness.cfn.outputs.pop("WebSocketCustomUrl")
    harness.probe = Probe(harness.events, 401)
    harness.run(env="prod")
    assert harness.cfn.termination_protected is True
    assert harness.first("update_termination_protection") > harness.first("execute_change_set")
    assert harness.first("update_termination_protection") < harness.first("probe")
    assert harness.events.count("set_stack_policy") == 3
    assert harness.events.count("get_stack_policy") == 3
    root_policy = json.loads(harness.cfn.nested_policies["stk-useast2-oecalc-ws-prod"])
    assert root_policy["Statement"][1]["Effect"] == "Deny"
    nested = {name: json.loads(body) for name, body in harness.cfn.nested_policies.items() if "nested" in name}
    assert len(nested) == 2
    assert all(policy["Statement"][1]["Effect"] == "Deny" for policy in nested.values())


def test_a_prod_policy_that_reads_back_differently_fails(harness: Harness) -> None:
    harness.cfn.outputs.pop("WebSocketCustomUrl")
    harness.cfn.readback = {NESTED_ARN.format("DataStack"): json.dumps({"Statement": []})}
    with pytest.raises(ScriptError, match="stack policy of DataStack read back differs"):
        harness.run(env="prod")
    assert "probe" not in harness.events


def test_prod_termination_protection_must_read_back_as_on(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    harness.cfn.outputs.pop("WebSocketCustomUrl")
    monkeypatch.setattr(harness.cfn, "update_termination_protection", lambda **_: None)
    with pytest.raises(ScriptError, match="termination protection is not on"):
        harness.run(env="prod")


def test_the_prod_policy_files_are_the_versioned_ones() -> None:
    files = cfn_deploy._policy_files(CLOUDFORMATION_DIR)
    assert set(files) == {"root", "DataStack", "SecurityStack"}
    for name in files.values():
        assert json.loads(cfn_deploy._read_policy(CLOUDFORMATION_DIR, name))["Statement"]


def test_a_missing_policy_registry_entry_or_file_is_refused(tmp_path: Path) -> None:
    templates = tmp_path / "templates"
    templates.mkdir()
    (templates / "stacks.json").write_text(json.dumps({"prodStackPolicies": {"root": "a.json"}}), encoding="utf-8")
    with pytest.raises(ScriptError, match="lacks prodStackPolicies"):
        cfn_deploy._policy_files(tmp_path)
    with pytest.raises(ScriptError, match="cannot read a stack policy file"):
        cfn_deploy._read_policy(tmp_path, "missing.json")


def policy_run(
    cfn: FakeCfn, env: str = "dev", base: Path = CLOUDFORMATION_DIR
) -> tuple[list[str], Masker, io.StringIO]:
    out = io.StringIO()
    lines: list[str] = []
    masker = Masker(out=out, environ={})
    cfn_deploy.check_nested_policy(env, cfn=cfn, masker=masker, report=lines.append, base=base)
    return lines, masker, out


def test_the_rehearsal_sets_reads_back_and_restores_allow_all() -> None:
    events: list[str] = []
    cfn = FakeCfn(events, root_status="CREATE_COMPLETE")
    lines, _, out = policy_run(cfn)
    assert lines == [
        "DataStack: prod policy set and read back",
        "SecurityStack: prod policy set and read back",
        "DataStack: allow-all restored",
        "SecurityStack: allow-all restored",
    ]
    assert json.loads(cfn.nested_policies[NESTED_ARN.format("DataStack")]) == json.loads(cfn_deploy.ALLOW_ALL_POLICY)
    assert f"::add-mask::{NESTED_ARN.format('DataStack')}" in out.getvalue()
    assert events.count("list_stack_resources") == 2  # two pages


def test_the_rehearsal_restores_allow_all_even_when_a_policy_differs() -> None:
    cfn = FakeCfn([], root_status="CREATE_COMPLETE")
    cfn.readback = {NESTED_ARN.format("SecurityStack"): json.dumps({"Statement": []})}
    with pytest.raises(ScriptError, match="SecurityStack read back differs") as caught:
        policy_run(cfn)
    assert "NESTED" not in str(caught.value)
    cfn.readback = {}
    assert json.loads(cfn.nested_policies[NESTED_ARN.format("SecurityStack")]) == json.loads(
        cfn_deploy.ALLOW_ALL_POLICY
    )


def test_the_rehearsal_reports_a_refused_policy_by_code() -> None:
    cfn = FakeCfn([], root_status="CREATE_COMPLETE", set_policy_error=client_error("AccessDenied", ACCOUNT))
    with pytest.raises(ScriptError, match=r"cannot set the stack policy of DataStack \(AccessDenied\)"):
        policy_run(cfn)


def test_the_rehearsal_is_dev_only_and_needs_a_stack() -> None:
    with pytest.raises(ScriptError, match="only runs on dev"):
        policy_run(FakeCfn([], root_status="CREATE_COMPLETE"), env="prod")
    with pytest.raises(ScriptError, match="deploy dev first"):
        policy_run(FakeCfn([]))


def test_a_nested_stack_missing_from_the_root_fails() -> None:
    cfn = FakeCfn([], root_status="CREATE_COMPLETE")
    with pytest.raises(ScriptError, match="nested stack not found in the root stack: Ghost"):
        cfn_deploy._nested_stack_ids(cfn, "root", ("DataStack", "Ghost"), Masker(out=io.StringIO(), environ={}))


def test_a_nested_stack_listing_that_never_ends_fails_closed() -> None:
    class Endless:
        calls = 0

        def list_stack_resources(self, **_: Any) -> dict[str, Any]:
            self.calls += 1
            return {"StackResourceSummaries": [], "NextToken": "same"}

    cfn = Endless()
    with pytest.raises(ScriptError, match="listing did not end"):
        cfn_deploy._nested_stack_ids(cfn, "root", ("DataStack",), Masker(out=io.StringIO(), environ={}))
    assert cfn.calls == cfn_deploy.MAX_PAGES


def test_an_invalid_policy_json_read_back_is_reported() -> None:
    cfn = FakeCfn([], root_status="CREATE_COMPLETE")
    cfn.readback = {"stack": "not json"}
    with pytest.raises(ScriptError, match="not valid JSON"):
        cfn_deploy._apply_policy(cfn, "stack", json.dumps({"Statement": []}), "DataStack")


def make_services(harness: Harness) -> Services:
    return Services(
        front=Clients(sts=harness.front, ssm=harness.front, acm=harness.front, apigateway=harness.front),
        cfn=harness.cfn,
        s3=FakeS3(harness.events),
    )


def test_main_runs_a_review_and_returns_zero(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    code = cfn_deploy.main(
        ["deploy", "--env", "dev", "--mode", "review-only"],
        environ=harness.environ,
        services=make_services(harness),
        hooks=harness.hooks(),
    )
    assert code == 0
    assert_no_identifier(harness, capsys)


def test_main_turns_a_refusal_into_a_sanitized_annotation(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    harness.environ["COGNITO_USER_POOL_ID"] = ""
    code = cfn_deploy.main(
        ["deploy", "--env", "dev", "--mode", "deploy"],
        environ=harness.environ,
        services=make_services(harness),
        hooks=harness.hooks(),
    )
    assert code == 1
    assert "::error::required variables are empty or not set: COGNITO_USER_POOL_ID" in capsys.readouterr().out


def test_main_hides_the_details_of_an_unexpected_error(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    def explode(**_: Any) -> None:
        raise RuntimeError(f"secret {ACCOUNT} {BUCKET}")

    harness.cfn.create_change_set = explode  # type: ignore[method-assign]
    code = cfn_deploy.main(
        ["deploy", "--env", "dev", "--mode", "deploy"],
        environ=harness.environ,
        services=make_services(harness),
        hooks=harness.hooks(),
    )
    out = shown(capsys.readouterr().out)
    assert code == 1
    assert "unexpected RuntimeError in the deploy step" in out
    assert ACCOUNT not in out
    assert BUCKET not in out


def test_main_runs_the_nested_policy_check(harness: Harness) -> None:
    harness.cfn.root_status = "CREATE_COMPLETE"
    code = cfn_deploy.main(
        ["check-nested-policy", "--env", "dev"], environ=harness.environ, services=make_services(harness)
    )
    assert code == 0
    assert len(harness.cfn.nested_policies) == 2


def test_main_rejects_review_only_for_prod(harness: Harness, capsys: pytest.CaptureFixture[str]) -> None:
    code = cfn_deploy.main(
        ["deploy", "--env", "prod", "--mode", "review-only"],
        environ=harness.environ,
        services=make_services(harness),
        hooks=harness.hooks(),
    )
    assert code == 1
    assert harness.events == []
    assert "review-only is only available for dev" in capsys.readouterr().out


def test_the_report_goes_to_the_summary_only_when_the_runner_provides_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    masker = Masker(out=io.StringIO(), environ={})
    masker.mask("exampleapi1")
    cfn_deploy._make_report(masker, {})("line exampleapi1")
    assert capsys.readouterr().out == "line ***\n"
    summary = tmp_path / "s.md"
    environ = {"GITHUB_STEP_SUMMARY": str(summary)}
    cfn_deploy._make_report(Masker(out=io.StringIO(), environ=environ), environ)("plain line")
    assert summary.read_text(encoding="utf-8") == "plain line\n"


def test_build_services_creates_bounded_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[str] = []

    def fake_client(service: str, region: str) -> str:
        created.append(service)
        return service

    monkeypatch.setattr(front_checks, "aws_client", fake_client)
    monkeypatch.setattr(cfn_deploy, "aws_client", fake_client)
    services = cfn_deploy._build_services("dev")
    assert services.cfn == "cloudformation"
    assert created == ["sts", "ssm", "acm", "apigateway", "cloudformation", "s3"]


def test_the_runtime_parameters_cover_every_run_time_root_parameter() -> None:
    values = front_checks.RuntimeValues()
    keys = set(cfn_deploy.runtime_parameters(values))
    template = (CLOUDFORMATION_DIR / "templates" / "root.yaml").read_text(encoding="utf-8")
    for key in keys:
        assert f"\n  {key}:\n    Type: String" in template


def test_the_parameter_file_must_hold_tags(tmp_path: Path) -> None:
    base = tmp_path
    (base / "templates").mkdir()
    (base / "parameters").mkdir()
    registry = {"environments": {"dev": {"parameters": "parameters/dev.json"}}}
    (base / "templates" / "stacks.json").write_text(json.dumps(registry), encoding="utf-8")
    (base / "parameters" / "dev.json").write_text(json.dumps({"Parameters": {}}), encoding="utf-8")
    with pytest.raises(ScriptError, match="must hold a Tags map"):
        cfn_deploy._tags("dev", base)


def test_the_change_set_name_is_safe_and_stable() -> None:
    assert cfn_deploy._change_set_name({"GITHUB_RUN_ID": "9", "GITHUB_RUN_ATTEMPT": "2"}) == "deploy-9-2"
    assert cfn_deploy._change_set_name({"GITHUB_RUN_ID": "a b/c"}) == "deploy-a-b-c-1"
    assert cfn_deploy._change_set_name({}).startswith("deploy-local-")


def test_the_prod_smoke_test_accepts_only_401(harness: Harness) -> None:
    harness.probe = Probe(harness.events, 403)
    with pytest.raises(ScriptError, match="expected 401"):
        harness.run(env="prod")
