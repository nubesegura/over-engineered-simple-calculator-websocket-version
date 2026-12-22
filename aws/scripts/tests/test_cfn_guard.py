"""Tests of cfn_guard.py on synthetic change-set fixtures (no AWS access)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

import cfn_guard as guard

FIXTURES = Path(__file__).parent / "fixtures" / "changesets"
STACK = "root-stack"
ROOT = "root-cs"
SUBSCRIPTION_NOTICE = "alert subscription will be replaced: the owner must confirm the new subscription"
TEMPORARY_NOTICE = "temporary allow-list entry matched: remove it after the next dev deploy"


def client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "secret-looking message"}}, "DescribeChangeSet")


class FixtureCfn:
    """Serves the pages of a fixture: the root by name, nested change sets by id."""

    def __init__(self, document: dict[str, Any], page_size: int = 2) -> None:
        self.sets: dict[str, list[dict[str, Any]]] = {ROOT: document["root"], **document["nested"]}
        self.page_size = page_size
        self.deleted: list[tuple[str, str]] = []
        self.described: list[str] = []
        self.statuses: list[str] = []
        self.delete_error: Exception | None = None
        self.describe_error: Exception | None = None

    def describe_change_set(
        self, ChangeSetName: str, StackName: str | None = None, NextToken: str = "0"
    ) -> dict[str, Any]:
        self.described.append(ChangeSetName)
        if self.describe_error:
            raise self.describe_error
        if ChangeSetName not in self.sets:
            raise client_error("ChangeSetNotFound")
        start = int(NextToken)
        changes = self.sets[ChangeSetName]
        status = self.statuses.pop(0) if self.statuses else "CREATE_COMPLETE"
        page: dict[str, Any] = {"Status": status, "Changes": changes[start : start + self.page_size]}
        if status == "CREATE_COMPLETE" and start + self.page_size < len(changes):
            page["NextToken"] = str(start + self.page_size)
        return page

    def delete_change_set(self, ChangeSetName: str, StackName: str) -> dict[str, Any]:
        if self.delete_error:
            raise self.delete_error
        self.deleted.append((StackName, ChangeSetName))
        return {}


def load(name: str) -> FixtureCfn:
    return FixtureCfn(json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8")))


def refused(cfn: FixtureCfn) -> guard.GuardRefusedError:
    with pytest.raises(guard.GuardRefusedError) as caught:
        guard.check_root_change_set(cfn, STACK, ROOT, sleep=lambda _: None)
    assert cfn.deleted == [(STACK, ROOT)]
    return caught.value


@pytest.mark.parametrize("name", ["first_create", "layer_change", "nested_dynamic_routed"])
def test_allowed_change_sets_pass_and_are_not_deleted(name: str) -> None:
    cfn = load(name)
    result = guard.check_root_change_set(cfn, STACK, ROOT)
    assert result.changes
    assert result.notices == []
    assert cfn.deleted == []


def test_email_change_passes_and_prints_the_notice_without_an_address() -> None:
    cfn = load("email_change")
    result = guard.check_root_change_set(cfn, STACK, ROOT)
    assert result.notices == [SUBSCRIPTION_NOTICE]
    assert cfn.deleted == []


def test_conditional_replacement_of_the_subscription_passes_with_the_notice() -> None:
    result = guard.check_root_change_set(load("subscription_conditional"), STACK, ROOT)
    assert result.notices == [SUBSCRIPTION_NOTICE]


def test_first_create_reads_every_nested_change_set_across_pages() -> None:
    cfn = load("first_create")
    guard.check_root_change_set(cfn, STACK, ROOT)
    assert cfn.described.count(ROOT) == 2
    assert {f"nested-{n}" for n in ("SecurityStack", "DataStack", "ApiStack", "OpsStack")} <= set(cfn.described)


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("layer_remove_unpaired", "Remove without a paired Add"),
        ("layer_remove_prefix_mismatch", "Remove without a paired Add"),
        ("layer_two_removes_one_add", "Remove without a paired Add"),
        ("layer_remove_in_wrong_scope", "Remove is not allowed: DataStack/CoreLayer0123456789"),
        ("layer_replaced", "Modify with Replacement=True is not allowed: ApiStack/CoreLayer0123456789"),
        ("subscription_remove", "Remove is not allowed: OpsStack/AlertsEmailSubscription"),
        ("subscription_wrong_scope", "Modify with Replacement=True is not allowed: DataStack/"),
        ("table_replacement", "Modify with Replacement=True is not allowed: DataStack/HistoryTable"),
        ("table_conditional", "Modify with Replacement=Conditional is not allowed: DataStack/HistoryTable"),
        ("domain_remove", "Remove is not allowed: ApiStack/WsDomainNameResource"),
        ("root_resource_remove", "Remove is not allowed: Stray"),
        ("resource_dynamic", "Dynamic is not allowed: ApiStack/CalcFunction"),
        ("resource_import", "Import is not allowed: ApiStack/CalcFunction"),
        ("resource_sync_with_actual", "SyncWithActual is not allowed: ApiStack/CalcFunction"),
        ("unknown_replacement", "unknown Replacement 'Sometimes'"),
        ("unknown_action", "unknown Action 'Rename'"),
        ("modify_without_replacement", "Modify without Replacement"),
        ("nested_without_changesetid", "nested stack change without ChangeSetId: ApiStack"),
        ("nested_replaced", "nested stack with Replacement=True: ApiStack"),
        ("nested_conditional", "nested stack with Replacement=Conditional: ApiStack"),
        ("nested_remove", "nested stack Remove is not allowed: ApiStack"),
        ("nested_import", "nested stack Import is not allowed: ApiStack"),
        ("nested_sync_with_actual", "nested stack SyncWithActual is not allowed: ApiStack"),
        ("nested_unknown_replacement", "unknown Replacement 'Maybe'"),
        ("nested_dynamic_child_refuses", "Modify with Replacement=True is not allowed: DataStack/HistoryTable"),
        ("nested_in_nested", "a nested stack inside a nested stack is not supported: ApiStack/InnerStack"),
        ("non_resource_entry", "unexpected change entry"),
    ],
)
def test_refused_change_sets_are_deleted_and_name_the_resource(name: str, text: str) -> None:
    error = refused(load(name))
    assert any(text in violation for violation in error.violations), error.violations


def test_nested_dynamic_with_changeset_id_is_judged_by_its_child() -> None:
    cfn = load("nested_dynamic_routed")
    guard.check_root_change_set(cfn, STACK, ROOT)
    assert "nested-ApiStack" in cfn.described


def test_nested_stack_without_changeset_id_does_not_read_a_child() -> None:
    cfn = load("nested_without_changesetid")
    refused(cfn)
    assert cfn.described == [ROOT]


def test_refusal_messages_carry_no_details_or_values() -> None:
    error = refused(load("table_replacement"))
    assert "Endpoint" not in str(error) and "@" not in str(error)


def test_subscription_entry_never_accepts_a_remove_even_with_an_add() -> None:
    cfn = load("subscription_remove")
    cfn.sets["nested-OpsStack"].append(
        {
            "Type": "Resource",
            "ResourceChange": {
                "Action": "Add",
                "LogicalResourceId": "AlertsEmailSubscription",
                "ResourceType": "AWS::SNS::Subscription",
            },
        }
    )
    assert any("Remove is not allowed" in v for v in refused(cfn).violations)


def test_describe_errors_refuse_without_the_message() -> None:
    cfn = load("first_create")
    cfn.describe_error = client_error("AccessDenied")
    error = refused(cfn)
    assert error.violations == ["cannot describe the change set (AccessDenied)"]


def test_non_client_errors_refuse_with_the_class_name() -> None:
    cfn = load("first_create")
    cfn.describe_error = EndpointConnectionError(endpoint_url="https://example.invalid")
    assert refused(cfn).violations == ["cannot describe the change set (EndpointConnectionError)"]


def test_a_child_that_cannot_be_read_refuses_with_its_name() -> None:
    cfn = load("layer_change")
    del cfn.sets["nested-ApiStack"]
    assert any(v.startswith("ApiStack: cannot describe") for v in refused(cfn).violations)


def test_a_failed_deletion_is_reported_as_a_note() -> None:
    cfn = load("table_replacement")
    cfn.delete_error = client_error("AccessDenied")
    with pytest.raises(guard.GuardRefusedError) as caught:
        guard.check_root_change_set(cfn, STACK, ROOT)
    assert caught.value.violations[-1] == "the change set could not be deleted (AccessDenied); delete it by hand"


def test_pending_change_set_is_polled_until_complete() -> None:
    cfn = load("layer_change")
    cfn.statuses = ["CREATE_PENDING", "CREATE_IN_PROGRESS"]
    pauses: list[float] = []
    guard.check_root_change_set(cfn, STACK, ROOT, sleep=pauses.append)
    assert pauses == [guard.POLL_SECONDS, guard.POLL_SECONDS]


def test_polling_has_a_maximum() -> None:
    cfn = load("layer_change")
    cfn.statuses = ["CREATE_PENDING"] * 1000
    pauses: list[float] = []
    error = refused_with(cfn, pauses)
    assert len(pauses) == guard.TIMEOUT_SECONDS // guard.POLL_SECONDS
    assert "expected CREATE_COMPLETE" in error.violations[0]


def refused_with(cfn: FixtureCfn, pauses: list[float]) -> guard.GuardRefusedError:
    with pytest.raises(guard.GuardRefusedError) as caught:
        guard.check_root_change_set(cfn, STACK, ROOT, sleep=pauses.append)
    return caught.value


def test_failed_status_refuses() -> None:
    cfn = load("layer_change")
    cfn.statuses = ["FAILED"]
    assert "change set status is FAILED" in refused(cfn).violations[0]


def test_too_many_pages_refuse() -> None:
    cfn = FixtureCfn({"root": [{"Type": "Other"}] * (guard.MAX_PAGES + 5), "nested": {}}, page_size=1)
    assert refused(cfn).violations == ["change set has too many pages"]


class TestAllowlistFile:
    def test_shipped_file_has_exactly_the_closed_entries(self) -> None:
        rules = guard.load_allowlist()
        assert [(e.scope, e.type, e.pattern.pattern, e.notice) for e in rules.paired_removals] == [
            ("ApiStack", "AWS::Lambda::LayerVersion", "^CoreLayer[0-9a-f]{10}$", ""),
        ]
        assert [(e.scope, e.type, e.pattern.pattern, e.notice) for e in rules.replacements] == [
            ("OpsStack", "AWS::SNS::Subscription", "^AlertsEmailSubscription$", SUBSCRIPTION_NOTICE),
            ("ApiStack", "AWS::AppSync::DataSource", "^CalculateDataSource$", TEMPORARY_NOTICE),
            ("ApiStack", "AWS::AppSync::DataSource", "^CalculationsDataSource$", TEMPORARY_NOTICE),
            ("ApiStack", "AWS::AppSync::Resolver", "^CalculateResolver$", TEMPORARY_NOTICE),
            ("ApiStack", "AWS::AppSync::Resolver", "^HistoryResolver$", TEMPORARY_NOTICE),
            ("ApiStack", "AWS::Logs::LogGroup", "^GraphQlLogGroup$", TEMPORARY_NOTICE),
            (
                "ApiStack",
                "AWS::Lambda::EventSourceMapping",
                "^OpsPublisherFunctionCalculationsStream$",
                TEMPORARY_NOTICE,
            ),
        ]

    @pytest.mark.parametrize(
        "content",
        [
            "not json",
            "{}",
            '{"entries": [{"kind": "pairedRemoval"}]}',
            '{"entries": [{"kind": "other", "scope": "A", "type": "T", "idPattern": "x"}]}',
            '{"entries": [{"kind": "replacement", "scope": "", "type": "T", "idPattern": "x"}]}',
            '{"entries": [{"kind": "replacement", "scope": "A", "type": "T", "idPattern": "("}]}',
        ],
    )
    def test_malformed_file_refuses(self, tmp_path: Path, content: str) -> None:
        path = tmp_path / "allow.json"
        path.write_text(content, encoding="utf-8")
        with pytest.raises(guard.GuardRefusedError, match="cannot be read"):
            guard.load_allowlist(path)

    def test_missing_file_refuses(self, tmp_path: Path) -> None:
        with pytest.raises(guard.GuardRefusedError, match="OSError|FileNotFoundError"):
            guard.load_allowlist(tmp_path / "none.json")

    def test_check_deletes_the_change_set_when_the_file_cannot_be_read(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        original = guard.load_allowlist
        monkeypatch.setattr(guard, "load_allowlist", lambda: original(tmp_path / "none.json"))
        assert "cannot be read" in refused(load("layer_change")).violations[0]
