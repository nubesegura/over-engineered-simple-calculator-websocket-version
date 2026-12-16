"""Layout tests: what exists in the tree, how it is named and tagged, and how the parts connect.

Each check returns a list of violations. It must return an empty list on the real
tree and the listed messages on the tree with one planted defect (a small file under
``fixtures/templates/layout``). Offline only.
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path

import pytest

from conftest import (
    ENVIRONMENTS,
    NESTED_NAMES,
    RUNTIME_PARAMETERS,
    Check,
    Tree,
    as_list,
    expand_sub,
    fixture_names,
    load_cfn,
    parameter_problem,
    props,
    resources,
    run_planted,
    sub_text,
    walk,
)

MODULE = "layout"
STACK_ORDER = ("SecurityStack", "DataStack", "OpsStack", "ApiStack")
MANDATORY_TAGS = ("team-owner", "project-name", "app-name", "repo-name", "env-type")
FORBIDDEN_TYPE_PATTERNS = (
    r"AWS::WAFv2::WebACL",
    r"AWS::WAFv2::LoggingConfiguration",
    r"AWS::Backup::.*",
    r"AWS::ApiGateway::Account",
    r"AWS::CloudTrail::.*",
    r"AWS::Config::.*",
    r"AWS::GuardDuty::.*",
    r"AWS::SecurityHub::.*",
    r"AWS::AccessAnalyzer::.*",
    r"AWS::Macie::.*",
    r"AWS::Budgets::.*",
    r"AWS::Route53::.*",
    r"AWS::CertificateManager::.*",
    r"AWS::Cognito::.*",
    r"AWS::S3::Bucket",
    r"AWS::IAM::OIDCProvider",
)
# Resource type, name property, acronym (naming convention: <acronym>-<region>-<context>-<workload>[-<part>]-<env>).
NAME_RULES = (
    ("AWS::DynamoDB::Table", "TableName", "tb"),
    ("AWS::SQS::Queue", "QueueName", "sqs"),
    ("AWS::SNS::Topic", "TopicName", "sns"),
    ("AWS::Serverless::Function", "FunctionName", "fnc"),
    ("AWS::Serverless::LayerVersion", "LayerName", "lyr"),
    ("AWS::IAM::Role", "RoleName", "iamr"),
    ("AWS::IAM::RolePolicy", "PolicyName", "iamp"),
    ("AWS::CloudWatch::Alarm", "AlarmName", "alrm"),
    ("AWS::AppSync::GraphQLApi", "Name", "gql"),
    ("AWS::AppSync::Api", "Name", "appse"),
    ("AWS::ApiGatewayV2::Api", "Name", "apig"),
    ("AWS::ApiGatewayV2::Authorizer", "Name", "apiga"),
    ("AWS::KMS::Alias", "AliasName", "alias/kms"),
)
_NAME_BODY = r"-\$\{StrippedRegion\}-\$\{Context\}-\$\{Workload\}-(?:[a-z0-9-]+-)?\$\{EnvironmentType\}"


def _name_pattern(acronym: str) -> re.Pattern[str]:
    return re.compile("^" + re.escape(acronym) + _NAME_BODY + "$")


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def check_no_identity_resources(tree: Tree) -> list[str]:
    """The user pool is shared and supplied as a parameter: no Cognito resource and no CognitoMode switch."""
    problems: list[str] = []
    for name, template in tree.templates().items():
        for logical_id, body in resources(template):
            if str(body.get("Type", "")).startswith("AWS::Cognito::"):
                problems.append(f"{name}: {logical_id} is a {body['Type']}")
        if "CognitoMode" in json.dumps(template):
            problems.append(f"{name}: mentions CognitoMode")
    return problems


def check_no_cross_cutting_types(tree: Tree) -> list[str]:
    """Account-wide resource types belong to the baseline, never to this repository."""
    problems: list[str] = []
    for name, template in tree.templates().items():
        for logical_id, body in resources(template):
            resource_type = str(body.get("Type", ""))
            if any(re.fullmatch(pattern, resource_type) for pattern in FORBIDDEN_TYPE_PATTERNS):
                problems.append(f"{name}: {logical_id} has the forbidden type {resource_type}")
    return problems


def check_no_exports(tree: Tree) -> list[str]:
    """Values travel as parameters: no Export and no ImportValue anywhere."""
    problems: list[str] = []
    for name, template in tree.templates().items():
        for output, body in (template.get("Outputs") or {}).items():
            if "Export" in body:
                problems.append(f"{name}: output {output} has an Export")
        if any(isinstance(node, dict) and "Fn::ImportValue" in node for node in walk(template)):
            problems.append(f"{name}: uses Fn::ImportValue")
    return problems


def check_no_versions_or_deployments(tree: Tree) -> list[str]:
    """The stage deploys automatically and functions run $LATEST: no versions, aliases or explicit deployments."""
    problems: list[str] = []
    banned = {"AWS::Lambda::Version", "AWS::Lambda::Alias", "AWS::ApiGatewayV2::Deployment"}
    for name, template in tree.templates().items():
        for logical_id, body in resources(template):
            if body.get("Type") in banned:
                problems.append(f"{name}: {logical_id} is a {body['Type']}")
            if "AutoPublishAlias" in props(body):
                problems.append(f"{name}: {logical_id} publishes an alias")
    return problems


def check_parameter_files(tree: Tree) -> list[str]:
    """Every file key is a root parameter with an accepted value; every root parameter has a source."""
    problems: list[str] = []
    declared = tree.root.get("Parameters") or {}
    for env, document in tree.params.items():
        values = document.get("Parameters") or {}
        for key, value in values.items():
            if key not in declared:
                problems.append(f"{env}: parameter file key {key} is not a root parameter")
            elif (why := parameter_problem(tree.root, key, str(value))) is not None:
                problems.append(f"{env}: {why}")
        for key, spec in declared.items():
            if key not in values and "Default" not in spec and key not in RUNTIME_PARAMETERS:
                problems.append(f"{env}: root parameter {key} has no source")
    return problems


def check_parameter_files_hold_no_identifiers(tree: Tree) -> list[str]:
    """Parameter files never hold an account id, an ARN, an address or a domain; those arrive at deploy time."""
    problems: list[str] = []
    patterns = {
        "an account id": r"(?<![0-9])[0-9]{12}(?![0-9])",
        "an ARN": r"arn:",
        "an e-mail address": r"@",
        "a domain name": r"\.[a-z]{2,}$",
        "a pool id": r"[a-z]{2}-[a-z]+-[0-9]_",
    }
    for env, document in tree.params.items():
        for key, value in (document.get("Parameters") or {}).items():
            for label, pattern in patterns.items():
                if re.search(pattern, str(value)):
                    problems.append(f"{env}: {key} holds {label}")
    return problems


def check_tags(tree: Tree) -> list[str]:
    """The five mandatory tags, valid values, repo-name equal to the registry repository."""
    problems: list[str] = []
    repository = tree.stacks.get("repository")
    for env, document in tree.params.items():
        tags = document.get("Tags") or {}
        for tag in MANDATORY_TAGS:
            if not tags.get(tag):
                problems.append(f"{env}: tag {tag} is missing or empty")
        if set(tags) - set(MANDATORY_TAGS):
            problems.append(f"{env}: unexpected tags {sorted(set(tags) - set(MANDATORY_TAGS))}")
        if tags.get("env-type") != env:
            problems.append(f"{env}: tag env-type is {tags.get('env-type')!r}")
        if tags.get("repo-name") != repository:
            problems.append(f"{env}: tag repo-name is not the repository of the registry")
    return problems


def check_nested_parameters(tree: Tree) -> list[str]:
    """The root passes every child parameter that has no default, and nothing the child does not declare."""
    problems: list[str] = []
    for logical_id, body in resources(tree.root, "AWS::CloudFormation::Stack"):
        match = re.fullmatch(r"nested/([a-z]+)\.yaml", str(props(body).get("TemplateURL")))
        child = tree.nested.get(match.group(1)) if match else None
        if child is None:
            problems.append(f"{logical_id}: TemplateURL does not name a nested template")
            continue
        declared = child.get("Parameters") or {}
        passed = props(body).get("Parameters") or {}
        problems += [
            f"{logical_id}: parameter {p} is not passed"
            for p, s in declared.items()
            if "Default" not in s and p not in passed
        ]
        problems += [f"{logical_id}: passes {p}, which the child does not declare" for p in passed if p not in declared]
    return problems


def check_getatt_outputs(tree: Tree) -> list[str]:
    """Every GetAtt in the root reads an output that the named nested stack declares."""
    problems: list[str] = []
    stacks = {
        logical_id: tree.nested.get(str(props(body).get("TemplateURL")).removeprefix("nested/").removesuffix(".yaml"))
        for logical_id, body in resources(tree.root, "AWS::CloudFormation::Stack")
    }
    for node in walk(tree.root):
        if not (isinstance(node, dict) and "Fn::GetAtt" in node):
            continue
        target = node["Fn::GetAtt"]
        if isinstance(target, str):
            target = target.split(".", 1)
        stack, attribute = target[0], str(target[1])
        if stack not in stacks:
            problems.append(f"GetAtt of {stack}, which is not a nested stack of the root")
        elif not attribute.startswith("Outputs."):
            problems.append(f"GetAtt of {stack}.{attribute} is not an output")
        elif (stacks[stack] is None) or attribute.removeprefix("Outputs.") not in (stacks[stack] or {}).get(
            "Outputs", {}
        ):
            problems.append(f"GetAtt of {stack}.{attribute}: the nested stack declares no such output")
    return problems


def check_stack_order(tree: Tree) -> list[str]:
    """Four nested stacks in order security, data, ops, api; each reads only earlier ones; same list as the registry."""
    problems: list[str] = []
    listed = [name for name, body in resources(tree.root) if body.get("Type") == "AWS::CloudFormation::Stack"]
    if tuple(listed) != STACK_ORDER:
        problems.append(f"root stacks are {listed}, expected {list(STACK_ORDER)}")
    for logical_id, body in resources(tree.root):
        if body.get("Type") != "AWS::CloudFormation::Stack":
            problems.append(f"root resource {logical_id} is not a nested stack")
            continue
        for node in walk(props(body)):
            if isinstance(node, dict) and "Fn::GetAtt" in node:
                source = as_list(node["Fn::GetAtt"])[0]
                if source in listed and logical_id in listed and listed.index(source) >= listed.index(logical_id):
                    problems.append(f"{logical_id} reads {source}, which is created later")
    registered = [(s.get("logicalId"), s.get("template")) for s in tree.stacks.get("nestedStacks", [])]
    expected = [(stack, f"templates/nested/{stack.removesuffix('Stack').lower()}.yaml") for stack in STACK_ORDER]
    if registered != expected:
        problems.append("the nested list of the registry differs from the root order")
    flagged = [s.get("logicalId") for s in tree.stacks.get("nestedStacks", []) if s.get("sam")]
    if flagged != ["ApiStack"]:
        problems.append(f"registry marks {flagged} as SAM stacks, expected only ApiStack")
    return problems


def check_template_urls(tree: Tree) -> list[str]:
    """TemplateURL is a local relative path to a file that exists (the package step rewrites it)."""
    problems: list[str] = []
    for logical_id, body in resources(tree.root, "AWS::CloudFormation::Stack"):
        url = str(props(body).get("TemplateURL"))
        if re.match(r"^[a-z]+://", url) or url.startswith("/"):
            problems.append(f"{logical_id}: TemplateURL {url} is not a local relative path")
        elif not (tree.base / "templates" / url).is_file():
            problems.append(f"{logical_id}: TemplateURL {url} does not exist")
    return problems


def _expanded(tree: Tree, env: str) -> dict[str, str]:
    values = tree.params[env]["Parameters"]
    return {key: str(values[key]) for key in ("EnvironmentType", "Context", "Workload", "StrippedRegion")}


def check_names(tree: Tree) -> list[str]:
    """Every named resource is built from the four naming parameters with its acronym; no literal names."""
    problems: list[str] = []
    lambda_group = re.compile("^/aws/lambda/fnc" + _NAME_BODY + "$")
    access_group = re.compile("^/aws/apigateway/apig" + _NAME_BODY + "$")
    for name, template in tree.templates().items():
        for resource_type, prop, acronym in NAME_RULES:
            pattern = _name_pattern(acronym)
            for logical_id, body in resources(template, resource_type):
                text = sub_text(props(body).get(prop))
                if text is None or not pattern.match(text):
                    problems.append(
                        f"{name}: {logical_id}.{prop} does not follow {acronym}-<region>-<context>-<workload>-<env>"
                    )
        for logical_id, body in resources(template, "AWS::Logs::LogGroup"):
            text = sub_text(props(body).get("LogGroupName"))
            generated = text is not None and re.fullmatch(
                r"/aws/(appsync/apis/\$\{\w+\.ApiId\}|apigateway/\$\{\w+\}/\$\{EnvironmentType\})", text
            )
            if text is None or not (lambda_group.match(text) or access_group.match(text) or generated):
                problems.append(f"{name}: {logical_id}.LogGroupName is a literal or does not follow the convention")
        for logical_id, body in resources(template, "AWS::IAM::Role"):
            for policy in as_list(props(body).get("Policies")):
                text = sub_text(policy.get("PolicyName"))
                if text is None or not _name_pattern("iamp").match(text):
                    problems.append(
                        f"{name}: {logical_id} inline policy name does not follow iamp-<region>-<context>-<env>"
                    )
    return problems


def _collect_names(tree: Tree, env: str) -> dict[str, set[str]]:
    values = _expanded(tree, env)
    wanted = {
        "functions": ("AWS::Serverless::Function", "FunctionName"),
        "layers": ("AWS::Serverless::LayerVersion", "LayerName"),
        "roles": ("AWS::IAM::Role", "RoleName"),
        "tables": ("AWS::DynamoDB::Table", "TableName"),
        "queues": ("AWS::SQS::Queue", "QueueName"),
        "topics": ("AWS::SNS::Topic", "TopicName"),
        "alarms": ("AWS::CloudWatch::Alarm", "AlarmName"),
        "kmsAliases": ("AWS::KMS::Alias", "AliasName"),
    }
    found: dict[str, set[str]] = {key: set() for key in wanted}
    for template in tree.nested.values():
        for key, (resource_type, prop) in wanted.items():
            for _, body in resources(template, resource_type):
                text = sub_text(props(body).get(prop))
                if text is not None:
                    found[key].add(expand_sub(text, values))
    found["logGroups"] = set()
    for template in tree.nested.values():
        for _, body in resources(template, "AWS::Logs::LogGroup"):
            text = sub_text(props(body).get("LogGroupName"))
            if text is not None and text.startswith(("/aws/lambda/", "/aws/apigateway/apig-")):
                found["logGroups"].add(expand_sub(text, values))
    return found


def check_registry_names(tree: Tree) -> list[str]:
    """The names that must not exist before the first deploy are exactly the names the templates will create."""
    problems: list[str] = []
    for env in ENVIRONMENTS:
        listed = (tree.stacks.get("mustNotExist") or {}).get(env) or {}
        found = _collect_names(tree, env)
        for key in ("functions", "layers", "tables", "queues", "topics", "kmsAliases"):
            if set(listed.get(key, [])) != found[key]:
                problems.append(
                    f"{env}: registry {key} {sorted(listed.get(key, []))} "
                    f"differ from the templates {sorted(found[key])}"
                )
        for role in sorted(found["roles"] - set(listed.get("roles", []))):
            problems.append(f"{env}: role {role} is not in the registry")
        for alarm in sorted(found["alarms"]):
            if not any(fnmatch.fnmatchcase(alarm, pattern) for pattern in listed.get("alarms", [])):
                problems.append(f"{env}: alarm {alarm} matches no registry pattern")
        for group in sorted(found["logGroups"]):
            if not any(fnmatch.fnmatchcase(group, pattern) for pattern in listed.get("logGroups", [])):
                problems.append(f"{env}: log group {group} matches no registry pattern")
        root_name = "stk-{StrippedRegion}-{Context}-{Workload}-{EnvironmentType}".format(**_expanded(tree, env))
        if root_name not in listed.get("stacks", []) or tree.stacks["environments"][env]["rootStack"] != root_name:
            problems.append(f"{env}: root stack name {root_name} is not the registered one")
    return problems


def check_registry_content(tree: Tree) -> list[str]:
    """Registry fixed values: artifacts parameter and prefix, per-environment files, certificate parameter."""
    problems: list[str] = []
    stacks = tree.stacks
    if not str(stacks.get("artifactsBucketParameter", "")).startswith("/addons/"):
        problems.append("artifactsBucketParameter is not an add-ons parameter")
    if stacks.get("artifactsPrefixPattern") != "{repository}/{env}":
        problems.append("artifactsPrefixPattern is not {repository}/{env}")
    environments = stacks.get("environments") or {}
    for env in ENVIRONMENTS:
        entry = environments.get(env) or {}
        if entry.get("region") != "us-east-2" or entry.get("template") != "templates/root.yaml":
            problems.append(f"{env}: region or template of the registry entry is wrong")
        if not (tree.base / str(entry.get("parameters"))).is_file():
            problems.append(f"{env}: parameter file {entry.get('parameters')} does not exist")
    certificate = stacks.get("wsCertificateParameter") or {}
    if certificate.get("prod") is not None:
        problems.append("prod has a certificate parameter; the custom domain is dev only")
    if not str(certificate.get("dev") or "").startswith("/"):
        problems.append("dev has no certificate parameter name")
    if "mustNotExist" not in stacks:
        problems.append("mustNotExist is missing")
    return problems


def check_registry_policies(tree: Tree) -> list[str]:
    """The registry maps the root and the two protected nested stacks to versioned policy files that exist."""
    problems: list[str] = []
    mapping = tree.stacks.get("prodStackPolicies") or {}
    expected = {
        "root": "stack-policy-root-prod.json",
        "SecurityStack": "stack-policy-security-prod.json",
        "DataStack": "stack-policy-data-prod.json",
    }
    if mapping != expected:
        problems.append(f"prodStackPolicies is {mapping}, expected {expected}")
    for file in mapping.values():
        if not (tree.base / "templates" / str(file)).is_file():
            problems.append(f"policy file {file} does not exist")
    return problems


# --------------------------------------------------------------------------
# Fixture table: fixture name -> (check, messages that must appear)
# --------------------------------------------------------------------------

CASES: dict[str, tuple[Check, tuple[str, ...]]] = {
    "cognito_resource": (check_no_identity_resources, ("AWS::Cognito::UserPool",)),
    "cognito_mode_parameter": (check_no_identity_resources, ("mentions CognitoMode",)),
    "cross_cutting_types": (
        check_no_cross_cutting_types,
        (
            "AWS::WAFv2::WebACL",
            "AWS::WAFv2::LoggingConfiguration",
            "AWS::Backup::BackupPlan",
            "AWS::ApiGateway::Account",
            "AWS::CloudTrail::Trail",
            "AWS::Config::ConfigRule",
            "AWS::GuardDuty::Detector",
            "AWS::SecurityHub::Hub",
            "AWS::AccessAnalyzer::Analyzer",
            "AWS::Macie::Session",
            "AWS::Budgets::Budget",
            "AWS::Route53::HostedZone",
            "AWS::CertificateManager::Certificate",
            "AWS::Cognito::UserPool",
            "AWS::S3::Bucket",
            "AWS::IAM::OIDCProvider",
        ),
    ),
    "export_in_child": (check_no_exports, ("output KmsKeyArn has an Export",)),
    "import_value_in_root": (check_no_exports, ("uses Fn::ImportValue",)),
    "function_version": (check_no_versions_or_deployments, ("AWS::Lambda::Version", "publishes an alias")),
    "stage_deployment": (check_no_versions_or_deployments, ("AWS::ApiGatewayV2::Deployment",)),
    "params_unknown_key": (check_parameter_files, ("not a root parameter",)),
    "params_value_refused": (check_parameter_files, ("LogRetentionDays: '17' is not an allowed value",)),
    "params_source_missing": (check_parameter_files, ("root parameter Orphan has no source",)),
    "params_hold_arn": (check_parameter_files_hold_no_identifiers, ("holds an ARN",)),
    "params_hold_account_id": (check_parameter_files_hold_no_identifiers, ("holds an account id",)),
    "params_hold_email": (check_parameter_files_hold_no_identifiers, ("holds an e-mail address",)),
    "params_hold_domain": (check_parameter_files_hold_no_identifiers, ("holds a domain name",)),
    "params_hold_pool_id": (check_parameter_files_hold_no_identifiers, ("holds a pool id",)),
    "tags_missing": (check_tags, ("tag app-name is missing or empty",)),
    "tags_empty_value": (check_tags, ("tag team-owner is missing or empty",)),
    "tags_wrong_env": (check_tags, ("tag env-type is 'dev'",)),
    "tags_wrong_repo": (check_tags, ("tag repo-name is not the repository",)),
    "tags_extra": (check_tags, ("unexpected tags",)),
    "child_parameter_not_passed": (check_nested_parameters, ("ApiStack: parameter KmsKeyArn is not passed",)),
    "root_passes_unknown_parameter": (check_nested_parameters, ("passes Nope, which the child does not declare",)),
    "getatt_missing_output": (check_getatt_outputs, ("no such output",)),
    "getatt_plain_attribute": (check_getatt_outputs, ("is not an output",)),
    "getatt_non_stack": (check_getatt_outputs, ("which is not a nested stack",)),
    "stack_reads_later_stack": (check_stack_order, ("SecurityStack reads ApiStack, which is created later",)),
    "stack_order_swapped": (check_stack_order, ("root stacks are",)),
    "root_resource_not_stack": (check_stack_order, ("root resource Extra is not a nested stack",)),
    "registry_nested_list_swapped": (check_stack_order, ("nested list of the registry differs",)),
    "registry_sam_flag_missing": (check_stack_order, ("expected only ApiStack",)),
    "template_url_remote": (check_template_urls, ("is not a local relative path",)),
    "template_url_missing": (check_template_urls, ("does not exist",)),
    "name_literal_table": (check_names, ("CalculationsTable.TableName does not follow tb-",)),
    "name_wrong_acronym": (check_names, ("OpsPublisherDlq.QueueName does not follow sqs-",)),
    "name_without_environment": (check_names, ("CalculateRole.RoleName does not follow iamr-",)),
    "name_log_group_literal": (check_names, ("CalculateLogGroup.LogGroupName is a literal",)),
    "name_policy_literal": (check_names, ("CalculateRole inline policy name does not follow iamp-",)),
    "registry_role_missing": (
        check_registry_names,
        ("role iamr-useast2-oecalc-ws-handler-dev is not in the registry",),
    ),
    "registry_function_wrong": (check_registry_names, ("registry functions",)),
    "registry_alarm_pattern_wrong": (check_registry_names, ("matches no registry pattern",)),
    "registry_root_name_wrong": (check_registry_names, ("is not the registered one",)),
    "registry_prefix_wrong": (check_registry_content, ("artifactsPrefixPattern",)),
    "registry_artifacts_wrong": (check_registry_content, ("artifactsBucketParameter",)),
    "registry_prod_certificate": (check_registry_content, ("prod has a certificate parameter",)),
    "registry_parameters_missing": (check_registry_content, ("parameter file",)),
    "registry_policy_unmapped": (check_registry_policies, ("prodStackPolicies is",)),
}

CHECKS = sorted({case[0] for case in CASES.values()}, key=lambda fn: fn.__name__)


@pytest.mark.parametrize("check", CHECKS, ids=lambda fn: fn.__name__)
def test_real_tree_passes(tree: Tree, check: Check) -> None:
    assert check(tree) == []


@pytest.mark.parametrize("name", sorted(CASES))
def test_planted_defect_is_reported(tree: Tree, fixtures_dir: Path, name: str) -> None:
    check, expected = CASES[name]
    problems = run_planted(tree, fixtures_dir, MODULE, name, check)
    assert problems, f"{name}: the check accepted a defective tree"
    for message in expected:
        assert any(message in problem for problem in problems), f"{name}: {message!r} not reported in {problems}"


def test_fixtures_and_cases_match(fixtures_dir: Path) -> None:
    assert fixture_names(fixtures_dir, MODULE) == set(CASES)


def test_every_check_has_a_fixture() -> None:
    defined = {name for name, value in globals().items() if name.startswith("check_") and callable(value)}
    assert defined == {fn.__name__ for fn in CHECKS}


def test_forbidden_type_list_has_sixteen_entries() -> None:
    assert len(FORBIDDEN_TYPE_PATTERNS) == 16


def test_the_five_templates_are_found(tree: Tree) -> None:
    assert set(tree.templates()) == {"root", *NESTED_NAMES}
    assert sum(1 for _ in resources(tree.root, "AWS::CloudFormation::Stack")) == 4


def test_loader_expands_short_tags_and_refuses_non_mappings(tmp_path: Path) -> None:
    good = tmp_path / "good.yaml"
    good.write_text("A: !Sub x\nB: !GetAtt Res.Outputs.Key\nC: !Ref P\nD: !If [c, 1, 2]\n", encoding="utf-8")
    assert load_cfn(good) == {
        "A": {"Fn::Sub": "x"},
        "B": {"Fn::GetAtt": ["Res", "Outputs.Key"]},
        "C": {"Ref": "P"},
        "D": {"Fn::If": ["c", 1, 2]},
    }
    bad = tmp_path / "bad.yaml"
    bad.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(TypeError):
        load_cfn(bad)
