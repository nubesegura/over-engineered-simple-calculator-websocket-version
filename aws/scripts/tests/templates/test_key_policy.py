"""Key policy tests: the environment key, its alias and every statement of its policy.

The policy has eleven statements; a twelfth exists only when the account-level API Gateway
logs role is supplied. Each check returns violations and is exercised on the real tree
(none) and on a planted defect (``fixtures/templates/key_policy``). Offline only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from conftest import (
    Check,
    Tree,
    as_list,
    fixture_names,
    is_ref,
    props,
    resources,
    run_planted,
    sub_text,
)

MODULE = "key_policy"
ACCOUNT_ROOT = "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"
LOG_GROUP = "arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:"
LOG_GROUP_PATTERNS = [
    LOG_GROUP + "/aws/lambda/fnc-${StrippedRegion}-${Context}-${Workload}-*-${EnvironmentType}",
    LOG_GROUP + "/aws/apigateway/apig-${StrippedRegion}-${Context}-${Workload}-${EnvironmentType}",
    LOG_GROUP + "/aws/apigateway/*/${EnvironmentType}",
    LOG_GROUP + "/aws/appsync/apis/*",
]
ROLE_ARN = "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/"
ROLE_PATTERN = ROLE_ARN + "iamr-${StrippedRegion}-${Context}-${Workload}-*-${EnvironmentType}"
DEPLOY_ROLE = ROLE_ARN + "${DeployRoleName}"
ADMIN_ACTIONS = {
    "kms:Describe*", "kms:PutKeyPolicy", "kms:Create*", "kms:Update*", "kms:Enable*", "kms:RevokeGrant",
    "kms:List*", "kms:Disable*", "kms:Get*", "kms:Delete*", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
    "kms:TagResource", "kms:UntagResource", "kms:RetireGrant", "kms:RotateKeyOnDemand",
}  # fmt: skip
SIDS_WITHOUT_ROLE = [
    "KeyAdministration",
    "WorkloadRolesUse",
    "DeployRoleUse",
    "DeployRoleDecrypt",
    "DeployRoleGrants",
    "OperatorLogRead",
    "OperatorLogReadDescribe",
    "CloudWatchLogsService",
    "CloudWatchAlarmsToTopic",
    "DenyDirectGrants",
    "DenyGrantsOutsideDynamoDb",
]
S7_SID = "ApiGatewayAccountLogsRole"


def _service(name: str) -> str:
    return f"{name}.${{AWS::Region}}.amazonaws.com"


# --------------------------------------------------------------------------
# Reading the policy
# --------------------------------------------------------------------------


def _key(tree: Tree) -> dict[str, Any]:
    keys = [body for _, body in resources(tree.nested["security"], "AWS::KMS::Key")]
    return keys[0] if len(keys) == 1 else {}


def policy_statements(tree: Tree, role_supplied: bool) -> list[dict[str, Any]]:
    """The statements that exist for one value of the logs-role parameter (the Fn::If is resolved)."""
    result: list[dict[str, Any]] = []
    for item in as_list(props(_key(tree)).get("KeyPolicy", {}).get("Statement")):
        if isinstance(item, dict) and "Fn::If" in item:
            chosen = item["Fn::If"][1] if role_supplied else item["Fn::If"][2]
            if isinstance(chosen, dict) and chosen != {"Ref": "AWS::NoValue"}:
                result.append(chosen)
        else:
            result.append(item)
    return result


def by_sid(tree: Tree) -> dict[str, dict[str, Any]]:
    return {str(s.get("Sid")): s for s in policy_statements(tree, role_supplied=True)}


def _conditions(statement: dict[str, Any]) -> dict[str, Any]:
    return statement.get("Condition") or {}


def _texts(value: Any) -> list[str]:
    return [str(sub_text(v) or v) for v in as_list(value)]


def _via(statement: dict[str, Any]) -> list[str]:
    return sorted(_texts(_conditions(statement).get("StringEquals", {}).get("kms:ViaService")))


def _principal_root(statement: dict[str, Any]) -> bool:
    principal = statement.get("Principal")
    return isinstance(principal, dict) and sub_text(principal.get("AWS")) == ACCOUNT_ROOT


def _actions(statement: dict[str, Any]) -> set[str]:
    return {str(a) for a in as_list(statement.get("Action"))}


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def check_key_properties(tree: Tree) -> list[str]:
    """One symmetric, enabled, rotating key; window from the parameter; alias and outputs."""
    problems: list[str] = []
    security = tree.nested["security"]
    keys = list(resources(security, "AWS::KMS::Key"))
    if len(keys) != 1:
        return [f"expected one KMS key, found {len(keys)}"]
    logical_id, body = keys[0]
    key = props(body)
    expected = {
        "EnableKeyRotation": True,
        "Enabled": True,
        "KeySpec": "SYMMETRIC_DEFAULT",
        "KeyUsage": "ENCRYPT_DECRYPT",
    }
    problems += [
        f"key {name} is {key.get(name)!r}, expected {value!r}"
        for name, value in expected.items()
        if key.get(name) != value
    ]
    if not is_ref(key.get("PendingWindowInDays"), "KmsDeletionWindowDays"):
        problems.append("key PendingWindowInDays does not come from KmsDeletionWindowDays")
    window = (security.get("Parameters") or {}).get("KmsDeletionWindowDays") or {}
    if (window.get("MinValue"), window.get("MaxValue")) != (7, 30):
        problems.append("KmsDeletionWindowDays is not limited to 7..30")
    aliases = [props(b) for _, b in resources(security, "AWS::KMS::Alias")]
    if (
        len(aliases) != 1
        or sub_text(aliases[0].get("AliasName"))
        != "alias/kms-${StrippedRegion}-${Context}-${Workload}-${EnvironmentType}"
    ):
        problems.append("alias name is not alias/kms-<region>-<context>-<workload>-<env>")
    elif aliases[0].get("TargetKeyId") != {"Ref": logical_id}:
        problems.append("alias does not target the key")
    outputs = security.get("Outputs") or {}
    if (outputs.get("KmsKeyArn") or {}).get("Value") != {"Fn::GetAtt": [logical_id, "Arn"]}:
        problems.append("output KmsKeyArn is missing or not the key ARN")
    if (outputs.get("KmsKeyAliasName") or {}).get("Value") is None:
        problems.append("output KmsKeyAliasName is missing")
    return problems


def check_statement_set(tree: Tree) -> list[str]:
    """Eleven statements with the expected ids; the API Gateway logs role statement is the only optional one."""
    problems: list[str] = []
    without = [str(s.get("Sid")) for s in policy_statements(tree, role_supplied=False)]
    if without != SIDS_WITHOUT_ROLE:
        problems.append(f"expected eleven statements without the logs role {SIDS_WITHOUT_ROLE}, found {without}")
    with_role = [str(s.get("Sid")) for s in policy_statements(tree, role_supplied=True)]
    if with_role != [*SIDS_WITHOUT_ROLE[:-2], S7_SID, *SIDS_WITHOUT_ROLE[-2:]]:
        problems.append(f"expected twelve statements with the logs role, found {with_role}")
    return problems


def check_no_open_allow(tree: Tree) -> list[str]:
    """No Allow for a wildcard principal, for kms:*, or for the SNS and SQS service principals."""
    problems: list[str] = []
    for role_supplied in (False, True):
        for statement in policy_statements(tree, role_supplied):
            if statement.get("Effect") != "Allow":
                continue
            principal = statement.get("Principal")
            values = [principal] if isinstance(principal, str) else list((principal or {}).values())
            flat = [str(v) for value in values for v in as_list(value)]
            sid = statement.get("Sid")
            if "*" in flat:
                problems.append(f"{sid}: Allow for principal *")
            if any(v.startswith(("sns.", "sqs.")) for v in flat):
                problems.append(f"{sid}: Allow for the SNS or SQS service principal")
            if any(a in ("kms:*", "*") for a in _actions(statement)):
                problems.append(f"{sid}: Allow for kms:*")
    return problems


def check_key_administration(tree: Tree) -> list[str]:
    statement = by_sid(tree).get("KeyAdministration")
    if statement is None:
        return ["KeyAdministration: missing"]
    problems = []
    if statement.get("Effect") != "Allow" or not _principal_root(statement):
        problems.append("KeyAdministration: not an Allow for the account root")
    if _actions(statement) != ADMIN_ACTIONS:
        problems.append(
            f"KeyAdministration: actions differ from the administration list by "
            f"{sorted(_actions(statement) ^ ADMIN_ACTIONS)}"
        )
    return problems


def check_workload_use(tree: Tree) -> list[str]:
    statement = by_sid(tree).get("WorkloadRolesUse")
    if statement is None:
        return ["WorkloadRolesUse: missing"]
    problems = []
    if statement.get("Effect") != "Allow" or not _principal_root(statement):
        problems.append("WorkloadRolesUse: not an Allow for the account root")
    if _actions(statement) != {
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:ReEncrypt*",
        "kms:GenerateDataKey*",
        "kms:DescribeKey",
    }:
        problems.append("WorkloadRolesUse: actions differ from the data-use list")
    like = _conditions(statement).get("ArnLike", {}).get("aws:PrincipalArn")
    if sub_text(like) != ROLE_PATTERN:
        problems.append("WorkloadRolesUse: aws:PrincipalArn is not limited to the workload role names")
    if _via(statement) != sorted(_service(s) for s in ("dynamodb", "sqs", "logs")):
        problems.append("WorkloadRolesUse: kms:ViaService is not exactly dynamodb, sqs and logs")
    return problems


def check_deploy_role(tree: Tree) -> list[str]:
    problems = []
    sids = by_sid(tree)
    use, decrypt, grants = sids.get("DeployRoleUse"), sids.get("DeployRoleDecrypt"), sids.get("DeployRoleGrants")
    if use is None or decrypt is None or grants is None:
        return ["DeployRoleUse, DeployRoleDecrypt or DeployRoleGrants: missing"]
    for sid, statement in (("DeployRoleUse", use), ("DeployRoleDecrypt", decrypt), ("DeployRoleGrants", grants)):
        if statement.get("Effect") != "Allow" or not _principal_root(statement):
            problems.append(f"{sid}: not an Allow for the account root")
        if sub_text(_conditions(statement).get("ArnEquals", {}).get("aws:PrincipalArn")) != DEPLOY_ROLE:
            problems.append(f"{sid}: aws:PrincipalArn is not the deployment role")
    if _actions(use) != {"kms:DescribeKey"}:
        problems.append("DeployRoleUse: actions are not exactly kms:DescribeKey")
    if _via(use) != sorted(_service(s) for s in ("dynamodb", "logs", "sqs", "sns")):
        problems.append("DeployRoleUse: kms:ViaService is not exactly dynamodb, logs, sqs and sns")
    if _actions(decrypt) != {"kms:Decrypt"}:
        problems.append("DeployRoleDecrypt: actions are not exactly kms:Decrypt")
    if _via(decrypt) != [_service("dynamodb")]:
        problems.append("DeployRoleDecrypt: kms:ViaService is not exactly dynamodb")
    if _actions(grants) != {"kms:CreateGrant"}:
        problems.append("DeployRoleGrants: actions are not exactly kms:CreateGrant")
    if _via(grants) != [_service("dynamodb")]:
        problems.append("DeployRoleGrants: kms:ViaService is not exactly dynamodb")
    if _conditions(grants).get("Bool", {}).get("kms:GrantIsForAWSResource") != "true":
        problems.append("DeployRoleGrants: kms:GrantIsForAWSResource is not required")
    return problems


def check_operator_log_read(tree: Tree) -> list[str]:
    """Two Allow statements: Decrypt with the encryption context, DescribeKey without it."""
    problems = []
    sids = by_sid(tree)
    read, describe = sids.get("OperatorLogRead"), sids.get("OperatorLogReadDescribe")
    if read is None or describe is None:
        return ["OperatorLogRead or OperatorLogReadDescribe: missing"]
    for sid, statement in (("OperatorLogRead", read), ("OperatorLogReadDescribe", describe)):
        if statement.get("Effect") != "Allow" or not _principal_root(statement):
            problems.append(f"{sid}: not an Allow for the account root")
        if _via(statement) != [_service("logs")]:
            problems.append(f"{sid}: kms:ViaService is not exactly logs")
    if _actions(read) != {"kms:Decrypt"}:
        problems.append("OperatorLogRead: actions are not exactly kms:Decrypt")
    if _texts(_conditions(read).get("ArnLike", {}).get("kms:EncryptionContext:aws:logs:arn")) != LOG_GROUP_PATTERNS:
        problems.append("OperatorLogRead: encryption context is not the four log group patterns")
    if _actions(describe) != {"kms:DescribeKey"}:
        problems.append("OperatorLogReadDescribe: actions are not exactly kms:DescribeKey")
    if "ArnLike" in _conditions(describe):
        problems.append("OperatorLogReadDescribe: carries an encryption context, which DescribeKey never has")
    return problems


def check_logs_service(tree: Tree) -> list[str]:
    statement = by_sid(tree).get("CloudWatchLogsService")
    if statement is None:
        return ["CloudWatchLogsService: missing"]
    problems = []
    principal = statement.get("Principal") or {}
    if statement.get("Effect") != "Allow" or sub_text(principal.get("Service")) != _service("logs"):
        problems.append("CloudWatchLogsService: not an Allow for the regional logs service principal")
    if _actions(statement) != {
        "kms:Encrypt*",
        "kms:Decrypt*",
        "kms:ReEncrypt*",
        "kms:GenerateDataKey*",
        "kms:Describe*",
    }:
        problems.append("CloudWatchLogsService: actions differ from the logs service list")
    if (
        _texts(_conditions(statement).get("ArnLike", {}).get("kms:EncryptionContext:aws:logs:arn"))
        != LOG_GROUP_PATTERNS
    ):
        problems.append("CloudWatchLogsService: encryption context is not the four log group patterns")
    return problems


def check_alarm_publishing(tree: Tree) -> list[str]:
    statement = by_sid(tree).get("CloudWatchAlarmsToTopic")
    if statement is None:
        return ["CloudWatchAlarmsToTopic: missing"]
    problems = []
    if (
        statement.get("Effect") != "Allow"
        or (statement.get("Principal") or {}).get("Service") != "cloudwatch.amazonaws.com"
    ):
        problems.append("CloudWatchAlarmsToTopic: not an Allow for the CloudWatch service principal")
    if _actions(statement) != {"kms:Decrypt", "kms:GenerateDataKey*"}:
        problems.append("CloudWatchAlarmsToTopic: actions differ from Decrypt and GenerateDataKey*")
    if not is_ref(_conditions(statement).get("StringEquals", {}).get("aws:SourceAccount"), "AWS::AccountId"):
        problems.append("CloudWatchAlarmsToTopic: aws:SourceAccount is not required")
    return problems


def check_api_gateway_logs_role(tree: Tree) -> list[str]:
    """The optional statement uses the role as a condition, never as a principal, and only through logs."""
    problems = []
    security = tree.nested["security"]
    items = [
        i
        for i in as_list(props(_key(tree)).get("KeyPolicy", {}).get("Statement"))
        if isinstance(i, dict) and "Fn::If" in i
    ]
    if (
        len(items) != 1
        or items[0]["Fn::If"][0] != "HasApiGatewayLogsRole"
        or items[0]["Fn::If"][2] != {"Ref": "AWS::NoValue"}
    ):
        return ["the logs role statement is not a single Fn::If on HasApiGatewayLogsRole with AWS::NoValue otherwise"]
    expected_condition = {"Fn::Not": [{"Fn::Equals": [{"Ref": "ApiGatewayCloudWatchRoleArn"}, ""]}]}
    if (security.get("Conditions") or {}).get("HasApiGatewayLogsRole") != expected_condition:
        problems.append("HasApiGatewayLogsRole is not 'the role ARN is not empty'")
    statement = items[0]["Fn::If"][1]
    if statement.get("Effect") != "Allow" or not _principal_root(statement):
        problems.append(f"{S7_SID}: not an Allow for the account root")
    if not is_ref(_conditions(statement).get("ArnEquals", {}).get("aws:PrincipalArn"), "ApiGatewayCloudWatchRoleArn"):
        problems.append(f"{S7_SID}: aws:PrincipalArn is not the supplied role ARN")
    if _via(statement) != [_service("logs")]:
        problems.append(f"{S7_SID}: kms:ViaService is not exactly logs")
    if _actions(statement) != {"kms:Encrypt", "kms:GenerateDataKey*", "kms:Decrypt", "kms:DescribeKey"}:
        problems.append(f"{S7_SID}: actions differ from the four logs-role actions")
    return problems


def check_grant_denies(tree: Tree) -> list[str]:
    """Two separate Deny statements: a grant must come from an AWS service, and only DynamoDB may ask."""
    problems = []
    sids = by_sid(tree)
    first, second = sids.get("DenyDirectGrants"), sids.get("DenyGrantsOutsideDynamoDb")
    if first is None or second is None:
        return ["DenyDirectGrants or DenyGrantsOutsideDynamoDb: missing"]
    for sid, statement, condition in (
        ("DenyDirectGrants", first, {"BoolIfExists": {"kms:GrantIsForAWSResource": "false"}}),
        (
            "DenyGrantsOutsideDynamoDb",
            second,
            {"StringNotEqualsIfExists": {"kms:ViaService": {"Fn::Sub": _service("dynamodb")}}},
        ),
    ):
        if statement.get("Effect") != "Deny" or statement.get("Principal") != "*":
            problems.append(f"{sid}: not a Deny for every principal")
        if statement.get("Action") != "kms:CreateGrant" or statement.get("Resource") != "*":
            problems.append(f"{sid}: does not deny exactly kms:CreateGrant on *")
        if statement.get("Condition") != condition:
            problems.append(f"{sid}: condition is not exactly {condition}")
    return problems


# --------------------------------------------------------------------------
# Fixture table
# --------------------------------------------------------------------------

CASES: dict[str, tuple[Check, tuple[str, ...]]] = {
    "key_rotation_off": (check_key_properties, ("EnableKeyRotation is False",)),
    "key_disabled": (check_key_properties, ("key Enabled is False",)),
    "key_asymmetric": (check_key_properties, ("key KeySpec is 'RSA_2048'",)),
    "key_window_literal": (check_key_properties, ("PendingWindowInDays does not come from",)),
    "key_window_range_wide": (check_key_properties, ("not limited to 7..30",)),
    "key_alias_wrong": (check_key_properties, ("alias name is not",)),
    "key_output_missing": (check_key_properties, ("output KmsKeyArn is missing",)),
    "key_second": (check_key_properties, ("expected one KMS key, found 2",)),
    "statement_s4_merged": (check_statement_set, ("expected eleven statements without the logs role",)),
    "statement_extra": (check_statement_set, ("expected eleven statements without the logs role",)),
    "statement_sid_renamed": (check_statement_set, ("expected eleven statements without the logs role",)),
    "statement_s7_unconditional": (check_statement_set, ("expected eleven statements without the logs role",)),
    "allow_principal_star": (check_no_open_allow, ("DeployRoleUse: Allow for principal *",)),
    "allow_kms_star": (check_no_open_allow, ("KeyAdministration: Allow for kms:*",)),
    "allow_sqs_service": (check_no_open_allow, ("Allow for the SNS or SQS service principal",)),
    "s1_action_added": (check_key_administration, ("actions differ from the administration list",)),
    "s1_principal_wrong": (check_key_administration, ("not an Allow for the account root",)),
    "s2_via_service_removed": (check_workload_use, ("kms:ViaService is not exactly dynamodb, sqs and logs",)),
    "s2_via_service_extra": (check_workload_use, ("kms:ViaService is not exactly dynamodb, sqs and logs",)),
    "s2_role_pattern_wide": (check_workload_use, ("not limited to the workload role names",)),
    "s2_principal_condition_removed": (check_workload_use, ("not limited to the workload role names",)),
    "s3_grants_via_service_widened": (check_deploy_role, ("DeployRoleGrants: kms:ViaService is not exactly dynamodb",)),
    "s3_grants_without_aws_resource": (check_deploy_role, ("kms:GrantIsForAWSResource is not required",)),
    "s3_use_has_create_grant": (check_deploy_role, ("DeployRoleUse: actions are not exactly kms:DescribeKey",)),
    "s3_use_has_decrypt": (check_deploy_role, ("DeployRoleUse: actions are not exactly kms:DescribeKey",)),
    "s3_decrypt_has_generate_data_key": (
        check_deploy_role,
        ("DeployRoleDecrypt: actions are not exactly kms:Decrypt",),
    ),
    "s3_decrypt_via_service_widened": (
        check_deploy_role,
        ("DeployRoleDecrypt: kms:ViaService is not exactly dynamodb",),
    ),
    "s3_role_condition_removed": (check_deploy_role, ("DeployRoleUse: aws:PrincipalArn is not the deployment role",)),
    "s3_use_via_service_narrow": (check_deploy_role, ("DeployRoleUse: kms:ViaService is not exactly",)),
    "s4_decrypt_without_context": (check_operator_log_read, ("OperatorLogRead: encryption context is not the four",)),
    "s4_describe_with_context": (check_operator_log_read, ("carries an encryption context",)),
    "s4_pattern_differs_from_s5": (check_operator_log_read, ("OperatorLogRead: encryption context is not the four",)),
    "s4_pattern_wide": (check_operator_log_read, ("OperatorLogRead: encryption context is not the four",)),
    "s4_describe_inside_decrypt": (check_operator_log_read, ("OperatorLogRead: actions are not exactly kms:Decrypt",)),
    "s4_via_service_removed": (check_operator_log_read, ("OperatorLogRead: kms:ViaService is not exactly logs",)),
    "s5_pattern_wildcard": (check_logs_service, ("encryption context is not the four log group patterns",)),
    "s5_pattern_removed": (check_logs_service, ("encryption context is not the four log group patterns",)),
    "s5_condition_removed": (check_logs_service, ("encryption context is not the four log group patterns",)),
    "s5_principal_wrong": (check_logs_service, ("not an Allow for the regional logs service principal",)),
    "s6_source_account_removed": (check_alarm_publishing, ("aws:SourceAccount is not required",)),
    "s6_action_added": (check_alarm_publishing, ("actions differ",)),
    "s7_principal_arn_literal": (check_api_gateway_logs_role, ("aws:PrincipalArn is not the supplied role ARN",)),
    "s7_condition_inverted": (check_api_gateway_logs_role, ("HasApiGatewayLogsRole is not",)),
    "s7_via_service_removed": (check_api_gateway_logs_role, ("kms:ViaService is not exactly logs",)),
    "s7_else_branch_not_novalue": (check_api_gateway_logs_role, ("not a single Fn::If",)),
    "s7_principal_is_the_role": (check_api_gateway_logs_role, ("not an Allow for the account root",)),
    "s8_missing": (check_grant_denies, ("DenyDirectGrants or DenyGrantsOutsideDynamoDb: missing",)),
    "s9_missing": (check_grant_denies, ("DenyDirectGrants or DenyGrantsOutsideDynamoDb: missing",)),
    "s8_s9_merged": (check_grant_denies, ("DenyDirectGrants or DenyGrantsOutsideDynamoDb: missing",)),
    "s8_condition_true": (check_grant_denies, ("DenyDirectGrants: condition is not exactly",)),
    "s9_effect_allow": (check_grant_denies, ("DenyGrantsOutsideDynamoDb: not a Deny",)),
    "s9_condition_wrong_service": (check_grant_denies, ("DenyGrantsOutsideDynamoDb: condition is not exactly",)),
}

CHECKS = sorted({case[0] for case in CASES.values()}, key=lambda fn: fn.__name__)


@pytest.mark.parametrize("check", CHECKS, ids=lambda fn: fn.__name__)
def test_real_key_passes(tree: Tree, check: Check) -> None:
    assert check(tree) == []


@pytest.mark.parametrize("name", sorted(CASES))
def test_planted_defect_is_reported(tree: Tree, fixtures_dir: Path, name: str) -> None:
    check, expected = CASES[name]
    problems = run_planted(tree, fixtures_dir, MODULE, name, check)
    assert problems, f"{name}: the check accepted a defective key"
    for message in expected:
        assert any(message in problem for problem in problems), f"{name}: {message!r} not reported in {problems}"


def test_fixtures_and_cases_match(fixtures_dir: Path) -> None:
    assert fixture_names(fixtures_dir, MODULE) == set(CASES)


def test_every_check_has_a_fixture() -> None:
    defined = {name for name, value in globals().items() if name.startswith("check_") and callable(value)}
    assert defined == {fn.__name__ for fn in CHECKS}
