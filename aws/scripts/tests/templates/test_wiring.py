"""Wiring tests: how functions, roles, log groups, APIs, the key policy and the root pass things to each other.

Each check returns violations; it passes on the real tree and reports the listed
messages on the tree with one planted defect (``fixtures/templates/wiring``). Offline only.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import pytest

from conftest import (
    Check,
    Tree,
    as_list,
    expand_sub,
    fixture_names,
    is_ref,
    props,
    resources,
    run_planted,
    statements,
    sub_text,
    tree_functions,
)

MODULE = "wiring"
# function -> (its role, its log group, short name)
FUNCTION_PARTS = {
    "CalculateFunction": ("CalculateRole", "CalculateLogGroup", "calculate"),
    "WsAuthorizerFunction": ("WsAuthorizerRole", "WsAuthorizerLogGroup", "authorizer"),
    "WsHandlerFunction": ("WsHandlerRole", "WsHandlerLogGroup", "handler"),
    "OpsPublisherFunction": ("OpsPublisherRole", "OpsPublisherLogGroup", "ops-publisher"),
}
EXPECTED_ROUTES = {"$connect", "$disconnect", "calculate", "$default"}
EXPECTED_OUTPUTS = {
    "Region", "UserPoolId", "UserPoolClientId", "GraphQlUrl", "WebSocketUrl", "WebSocketCustomUrl",
    "EventsHttpDomain", "EventsRealtimeDomain",
}  # fmt: skip
EXPECTED_FLOWS: dict[tuple[str, str], Any] = {
    ("DataStack", "KmsKeyArn"): {"Fn::GetAtt": ["SecurityStack", "Outputs.KmsKeyArn"]},
    ("OpsStack", "KmsKeyArn"): {"Fn::GetAtt": ["SecurityStack", "Outputs.KmsKeyArn"]},
    ("ApiStack", "KmsKeyArn"): {"Fn::GetAtt": ["SecurityStack", "Outputs.KmsKeyArn"]},
    ("OpsStack", "OpsPublisherDlqName"): {"Fn::GetAtt": ["DataStack", "Outputs.OpsPublisherDlqName"]},
    ("ApiStack", "OpsPublisherDlqArn"): {"Fn::GetAtt": ["DataStack", "Outputs.OpsPublisherDlqArn"]},
    ("ApiStack", "CalculationsStreamArn"): {"Fn::GetAtt": ["DataStack", "Outputs.CalculationsStreamArn"]},
    ("ApiStack", "CalculationsTableArn"): {"Fn::GetAtt": ["DataStack", "Outputs.CalculationsTableArn"]},
    ("ApiStack", "IdempotencyTableArn"): {"Fn::GetAtt": ["DataStack", "Outputs.IdempotencyTableArn"]},
    ("ApiStack", "AlarmTopicArn"): {"Fn::GetAtt": ["OpsStack", "Outputs.AlertsTopicArn"]},
    ("ApiStack", "EventsHttpDomain"): {"Fn::GetAtt": ["OpsStack", "Outputs.EventsHttpDomain"]},
    ("ApiStack", "OpsNamespaceArn"): {"Fn::GetAtt": ["OpsStack", "Outputs.OpsNamespaceArn"]},
    ("OpsStack", "PermissionsBoundaryName"): {"Ref": "PermissionsBoundaryName"},
    ("ApiStack", "PermissionsBoundaryName"): {"Ref": "PermissionsBoundaryName"},
    ("SecurityStack", "DeployRoleName"): {"Ref": "DeployRoleName"},
    ("SecurityStack", "ApiGatewayCloudWatchRoleArn"): {"Ref": "ApiGatewayCloudWatchRoleArn"},
}
# Stack parameters that only one stack may receive.
EXCLUSIVE = {
    "DeployRoleName": "SecurityStack",
    "ApiGatewayCloudWatchRoleArn": "SecurityStack",
    "PermissionsBoundaryName": ("OpsStack", "ApiStack"),
}
NAMING = ("StrippedRegion", "Context", "Workload", "EnvironmentType")


def _api(tree: Tree) -> dict[str, Any]:
    resources_map: dict[str, Any] = tree.nested["api"]["Resources"]
    return resources_map


def _statement(document: dict[str, Any], sid: str) -> dict[str, Any]:
    for item in statements(document):
        if item.get("Sid") == sid:
            return item
    return {}


def _role_statements(tree: Tree, role: str) -> dict[str, Any]:
    return props(_api(tree).get(role) or {}).get("Policies", [{}])[0].get("PolicyDocument") or {}


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def _function_dir(tree: Tree, code_uri: Any) -> Path:
    return tree.base / "templates" / "nested" / str(code_uri)


def _imports_calc_core(tree: Tree, code_uri: Any) -> bool:
    """True when a Python file of the function package imports calc_core (it then needs the core layer)."""
    pattern = re.compile(r"^\s*(?:from|import)\s+calc_core\b", re.MULTILINE)
    return any(pattern.search(path.read_text(encoding="utf-8")) for path in _function_dir(tree, code_uri).glob("*.py"))


def _lists_calc_core(tree: Tree, code_uri: Any) -> bool:
    """True when the function requirements also name calc_core (the layer is the only place it is packaged)."""
    requirements = _function_dir(tree, code_uri) / "requirements.txt"
    return requirements.exists() and "calc_core" in requirements.read_text(encoding="utf-8").lower().replace("-", "_")


def check_function_wiring(tree: Tree) -> list[str]:
    """Each function has its own role and log group; names agree; runtime settings come from Globals."""
    problems: list[str] = []
    functions = tree_functions(tree)
    api = tree.nested["api"]
    glob = (api.get("Globals") or {}).get("Function") or {}
    if glob.get("Runtime") != "python3.14" or glob.get("Architectures") != ["arm64"]:
        problems.append("Globals.Function does not set python3.14 on arm64")
    if glob.get("Tracing") != {"Fn::If": ["IsTracingEnabled", "Active", "PassThrough"]}:
        problems.append("Globals.Function tracing does not come from EnableXRay")
    for name, (role, group, short) in FUNCTION_PARTS.items():
        function = props(functions.get(name) or {})
        if not function:
            problems.append(f"{name}: missing")
            continue
        if function.get("Role") != {"Fn::GetAtt": [role, "Arn"]}:
            problems.append(f"{name}: the role is not {role}")
        logging = function.get("LoggingConfig") or {}
        if logging.get("LogGroup") != {"Ref": group} or logging.get("LogFormat") != "JSON":
            problems.append(f"{name}: logging is not JSON into {group}")
        expected = f"fnc-${{StrippedRegion}}-${{Context}}-${{Workload}}-{short}-${{EnvironmentType}}"
        if sub_text(function.get("FunctionName")) != expected:
            problems.append(f"{name}: FunctionName is not {expected}")
        if sub_text(props(_api(tree).get(group) or {}).get("LogGroupName")) != f"/aws/lambda/{expected}":
            problems.append(f"{name}: log group {group} is not named after the function")
        if _statement(_role_statements(tree, role), "WriteOwnLogs").get("Resource") != {"Fn::GetAtt": [group, "Arn"]}:
            problems.append(f"{name}: {role} does not write exactly to {group}")
        for forbidden in ("Runtime", "Architectures", "Tracing"):
            if forbidden in function:
                problems.append(f"{name}: overrides {forbidden}")
        uses_layer = {"Ref": "CoreLayer"} in as_list(function.get("Layers"))
        imports_core = _imports_calc_core(tree, function.get("CodeUri"))
        if imports_core and not uses_layer:
            problems.append(f"{name}: the core layer is missing")
        if uses_layer and not imports_core:
            problems.append(f"{name}: the core layer is used without importing calc_core")
        if imports_core and _lists_calc_core(tree, function.get("CodeUri")):
            problems.append(f"{name}: calc_core is also listed in the function requirements")
    authorizer = props(functions.get("WsAuthorizerFunction") or {})
    if (authorizer.get("MemorySize"), authorizer.get("Timeout")) != (128, 5):
        problems.append("WsAuthorizerFunction: memory and timeout are not 128 and 5")
    layer = props(_api(tree).get("CoreLayer") or {})
    if (
        layer.get("RetentionPolicy") != "Delete"
        or layer.get("CompatibleRuntimes") != ["python3.14"]
        or layer.get("CompatibleArchitectures") != ["arm64"]
    ):
        problems.append("CoreLayer: not a python3.14 arm64 layer deleted with the stack")
    return problems


def check_sources_exist(tree: Tree) -> list[str]:
    """Function code, the schema and the resolver code named by the api template exist in the repository."""
    problems: list[str] = []
    nested_dir = tree.base / "templates" / "nested"
    for name, body in resources(tree.nested["api"]):
        for key in ("CodeUri", "DefinitionS3Location", "CodeS3Location"):
            value = props(body).get(key)
            if isinstance(value, str) and not (nested_dir / value).exists():
                problems.append(f"{name}: {key} {value} does not exist")
    return problems


def check_stream_mapping(tree: Tree) -> list[str]:
    """The publisher reads the calculations stream, retries three times and sends failed batches to the queue."""
    problems: list[str] = []
    function = props(tree_functions(tree).get("OpsPublisherFunction") or {})
    mapping = ((function.get("Events") or {}).get("CalculationsStream") or {}).get("Properties") or {}
    if (function.get("Events") or {}).get("CalculationsStream", {}).get("Type") != "DynamoDB":
        problems.append("the publisher has no DynamoDB stream event")
    if not is_ref(mapping.get("Stream"), "CalculationsStreamArn"):
        problems.append("the mapping does not read CalculationsStreamArn")
    if mapping.get("FunctionResponseTypes") != ["ReportBatchItemFailures"]:
        problems.append("the mapping does not report batch item failures")
    if mapping.get("BisectBatchOnFunctionError") is not True or mapping.get("MaximumRetryAttempts") != 3:
        problems.append("the mapping does not bisect and retry exactly three times")
    on_failure = (mapping.get("DestinationConfig") or {}).get("OnFailure") or {}
    if on_failure != {"Type": "SQS", "Destination": {"Ref": "OpsPublisherDlqArn"}}:
        problems.append("the mapping does not send failed batches to OpsPublisherDlqArn")
    if "INSERT" not in str(mapping.get("FilterCriteria")):
        problems.append("the mapping is not filtered to INSERT events")
    role = _role_statements(tree, "OpsPublisherRole")
    if _statement(role, "SendFailedBatches").get("Resource") != {"Ref": "OpsPublisherDlqArn"}:
        problems.append("the publisher role does not send to the queue of the mapping")
    if _statement(role, "ReadCalculationsStream").get("Resource") != {"Ref": "CalculationsStreamArn"}:
        problems.append("the publisher role does not read the stream of the mapping")
    return problems


def check_websocket_wiring(tree: Tree) -> list[str]:
    """Routes, integration, authorizer, route responses and invoke permissions of the WebSocket API."""
    problems: list[str] = []
    api = _api(tree)
    ws = props(api.get("WebSocketApi") or {})
    if ws.get("ProtocolType") != "WEBSOCKET" or ws.get("RouteSelectionExpression") != "$request.body.action":
        problems.append("WebSocketApi: not a WebSocket API selecting on $request.body.action")
    integration = props(api.get("WsHandlerIntegration") or {})
    uri = sub_text(integration.get("IntegrationUri")) or ""
    if (
        integration.get("IntegrationType") != "AWS_PROXY"
        or "${WsHandlerFunction.Arn}" not in uri
        or not uri.endswith("/invocations")
    ):
        problems.append("WsHandlerIntegration: not a proxy integration of WsHandlerFunction")
    authorizer = props(api.get("WsAuthorizer") or {})
    auth_uri = sub_text(authorizer.get("AuthorizerUri")) or ""
    if "${WsAuthorizerFunction.Arn}" not in auth_uri or not auth_uri.endswith("/invocations"):
        problems.append("WsAuthorizer: the URI is not WsAuthorizerFunction")
    routes = {name: props(body) for name, body in resources(tree.nested["api"], "AWS::ApiGatewayV2::Route")}
    if {r.get("RouteKey") for r in routes.values()} != EXPECTED_ROUTES:
        problems.append(
            f"routes are {sorted(str(r.get('RouteKey')) for r in routes.values())}, expected {sorted(EXPECTED_ROUTES)}"
        )
    for name, route in routes.items():
        if sub_text(route.get("Target")) != "integrations/${WsHandlerIntegration}":
            problems.append(f"{name}: the target is not WsHandlerIntegration")
    responses = {
        str(props(b).get("RouteId", {}).get("Ref"))
        for _, b in resources(tree.nested["api"], "AWS::ApiGatewayV2::RouteResponse")
    }
    for route_name in ("CalculateRoute", "DefaultRoute"):
        if (
            route_name not in responses
            or props(api.get(route_name) or {}).get("RouteResponseSelectionExpression") != "$default"
        ):
            problems.append(f"{route_name}: no route response selected with $default")
    permissions = {
        "WsAuthorizerInvokePermission": ("WsAuthorizerFunction", "${WebSocketApi}/authorizers/${WsAuthorizer}"),
        "WsHandlerInvokePermission": ("WsHandlerFunction", "${WebSocketApi}/*"),
    }
    for name, (function, source) in permissions.items():
        permission = props(api.get(name) or {})
        arn = sub_text(permission.get("SourceArn")) or ""
        if (
            not is_ref(permission.get("FunctionName"), function)
            or permission.get("Principal") != "apigateway.amazonaws.com"
        ):
            problems.append(f"{name}: not apigateway invoking {function}")
        if not arn.endswith(source) or "${AWS::AccountId}" not in arn:
            problems.append(f"{name}: SourceArn is not limited to {source} in this account")
    return problems


def check_graphql_and_events_wiring(tree: Tree) -> list[str]:
    """Resolvers, data sources, schema and the log group, role policy and role of both AppSync APIs."""
    problems: list[str] = []
    api, ops = _api(tree), tree.nested["ops"]["Resources"]
    history, calculate = props(api.get("HistoryResolver") or {}), props(api.get("CalculateResolver") or {})
    if (history.get("TypeName"), history.get("FieldName")) != ("Query", "history") or history.get("DataSourceName") != {
        "Fn::GetAtt": ["CalculationsDataSource", "Name"]
    }:
        problems.append("HistoryResolver: not Query.history on the calculations data source")
    if (calculate.get("TypeName"), calculate.get("FieldName")) != ("Mutation", "calculate") or calculate.get(
        "DataSourceName"
    ) != {"Fn::GetAtt": ["CalculateDataSource", "Name"]}:
        problems.append("CalculateResolver: not Mutation.calculate on the calculate data source")
    for name in ("HistoryResolver", "CalculateResolver"):
        if "GraphQlSchema" not in as_list((api.get(name) or {}).get("DependsOn")):
            problems.append(f"{name}: does not wait for the schema")
    for name in (
        "GraphQlSchema",
        "CalculationsDataSource",
        "CalculateDataSource",
        "HistoryResolver",
        "CalculateResolver",
    ):
        if props(api.get(name) or {}).get("ApiId") != {"Fn::GetAtt": ["GraphQlApi", "ApiId"]}:
            problems.append(f"{name}: does not belong to GraphQlApi")
    for name, kind in (("CalculationsDataSource", "AMAZON_DYNAMODB"), ("CalculateDataSource", "AWS_LAMBDA")):
        source = props(api.get(name) or {})
        if source.get("Type") != kind or source.get("ServiceRoleArn") != {
            "Fn::GetAtt": ["GraphQlDataSourceRole", "Arn"]
        }:
            problems.append(f"{name}: not a {kind} source with GraphQlDataSourceRole")
    if props(api.get("CalculateDataSource") or {}).get("LambdaConfig") != {
        "LambdaFunctionArn": {"Fn::GetAtt": ["CalculateFunction", "Arn"]}
    }:
        problems.append("CalculateDataSource: does not invoke CalculateFunction")
    for label, resource_map, log_group, policy, role, owner in (
        ("GraphQL", api, "GraphQlLogGroup", "GraphQlLogsRolePolicy", "GraphQlLogsRole", "GraphQlApi"),
        ("Events", ops, "EventsLogGroup", "EventsLogsRolePolicy", "EventsLogsRole", "EventsApi"),
    ):
        if (
            sub_text(props(resource_map.get(log_group) or {}).get("LogGroupName"))
            != f"/aws/appsync/apis/${{{owner}.ApiId}}"
        ):
            problems.append(f"{label}: the log group is not /aws/appsync/apis/<api id>")
        document = props(resource_map.get(policy) or {})
        if document.get("RoleName") != {"Ref": role}:
            problems.append(f"{label}: the role policy is not attached to {role}")
        if _statement(document.get("PolicyDocument") or {}, "WriteOwnLogGroup").get("Resource") != {
            "Fn::GetAtt": [log_group, "Arn"]
        }:
            problems.append(f"{label}: the role policy does not write exactly to {log_group}")
        config = props(resource_map.get(owner) or {})
        log_config = config.get("LogConfig") or (config.get("EventConfig") or {}).get("LogConfig") or {}
        if log_config.get("CloudWatchLogsRoleArn") != {"Fn::GetAtt": [role, "Arn"]}:
            problems.append(f"{label}: the API does not log through {role}")
    namespace = ops.get("OpsNamespace") or {}
    if props(namespace).get("Name") != "ops" or props(namespace).get("ApiId") != {"Fn::GetAtt": ["EventsApi", "ApiId"]}:
        problems.append("OpsNamespace: not the ops namespace of EventsApi")
    if "EventsLogsRolePolicy" not in as_list(namespace.get("DependsOn")):
        problems.append("OpsNamespace: does not wait for the logs role policy")
    if "onPublish" not in str(props(namespace).get("CodeHandlers")) or "onSubscribe" not in str(
        props(namespace).get("CodeHandlers")
    ):
        problems.append("OpsNamespace: no inline handlers")
    return problems


def check_root_outputs(tree: Tree) -> list[str]:
    """Only the outputs the clients need; the client id output is the public command-line client."""
    outputs = tree.root.get("Outputs") or {}
    problems = [f"output {name} is missing" for name in sorted(EXPECTED_OUTPUTS - set(outputs))]
    problems += [f"output {name} is not expected" for name in sorted(set(outputs) - EXPECTED_OUTPUTS)]
    expected_values = {
        "UserPoolClientId": {"Ref": "CognitoPublicAppClientId"},
        "UserPoolId": {"Ref": "CognitoUserPoolId"},
        "GraphQlUrl": {"Fn::GetAtt": ["ApiStack", "Outputs.GraphQlUrl"]},
        "WebSocketUrl": {"Fn::GetAtt": ["ApiStack", "Outputs.WebSocketUrl"]},
        "EventsHttpDomain": {"Fn::GetAtt": ["OpsStack", "Outputs.EventsHttpDomain"]},
        "EventsRealtimeDomain": {"Fn::GetAtt": ["OpsStack", "Outputs.EventsRealtimeDomain"]},
    }
    for name, value in expected_values.items():
        if name in outputs and outputs[name].get("Value") != value:
            problems.append(f"output {name} has the wrong value")
    if "WebSocketCustomUrl" in outputs and outputs["WebSocketCustomUrl"].get("Condition") != "UseCustomDomain":
        problems.append("output WebSocketCustomUrl is not conditional on UseCustomDomain")
    return problems


def check_custom_domain(tree: Tree) -> list[str]:
    """Custom domain, mapping and the two contract parameters exist only when the switch is true (dev)."""
    problems: list[str] = []
    expected_condition = {"Fn::Equals": [{"Ref": "EnableWsCustomDomain"}, "true"]}
    for label, template in (("root", tree.root), ("api", tree.nested["api"])):
        if (template.get("Conditions") or {}).get("UseCustomDomain") != expected_condition:
            problems.append(f"{label}: UseCustomDomain is not EnableWsCustomDomain = true")
    api = _api(tree)
    for name in ("WsDomainNameResource", "WsApiMapping", "WsDnsNameParameter", "WsHostedZoneIdParameter"):
        if (api.get(name) or {}).get("Condition") != "UseCustomDomain":
            problems.append(f"{name}: is not conditional on UseCustomDomain")
    domain = props(api.get("WsDomainNameResource") or {})
    config = (as_list(domain.get("DomainNameConfigurations")) or [{}])[0]
    if not is_ref(domain.get("DomainName"), "WsDomainName") or not is_ref(
        config.get("CertificateArn"), "WsCertificateArn"
    ):
        problems.append("WsDomainNameResource: host name and certificate do not come from the parameters")
    if config.get("EndpointType") != "REGIONAL" or config.get("SecurityPolicy") != "TLS_1_2":
        problems.append("WsDomainNameResource: not a regional TLS 1.2 domain")
    for name, leaf in (("WsDnsNameParameter", "dns-name"), ("WsHostedZoneIdParameter", "hosted-zone-id")):
        if (
            sub_text(props(api.get(name) or {}).get("Name"))
            != f"/${{Context}}/${{EnvironmentType}}/api-backends/${{Workload}}/{leaf}"
        ):
            problems.append(f"{name}: the parameter name is not the contract path for {leaf}")
    mapping = props(api.get("WsApiMapping") or {})
    if mapping.get("Stage") != {"Ref": "WebSocketStage"} or mapping.get("ApiId") != {"Ref": "WebSocketApi"}:
        problems.append("WsApiMapping: does not map the WebSocket API stage")
    return problems


def check_parameter_flow(tree: Tree) -> list[str]:
    """Values pass from the stack that owns them, and the exclusive ones reach only their stack."""
    problems: list[str] = []
    for (stack, parameter), expected in EXPECTED_FLOWS.items():
        passed = (props(tree.root["Resources"].get(stack) or {}).get("Parameters") or {}).get(parameter)
        if passed != expected:
            problems.append(f"{stack}.{parameter} is {passed!r}, expected {expected!r}")
    for parameter, owner in EXCLUSIVE.items():
        owners = {owner} if isinstance(owner, str) else set(owner)
        for stack, body in resources(tree.root, "AWS::CloudFormation::Stack"):
            if parameter in (props(body).get("Parameters") or {}) and stack not in owners:
                problems.append(f"{stack} receives {parameter}, which only {sorted(owners)} may")
    for stack, body in resources(tree.root, "AWS::CloudFormation::Stack"):
        passed = props(body).get("Parameters") or {}
        for name in NAMING:
            if not is_ref(passed.get(name), name):
                problems.append(f"{stack}: the naming parameter {name} is not passed unchanged")
    return problems


def check_deletion_policies(tree: Tree) -> list[str]:
    """Everything is deleted with its stack (development default); prod is protected by policy and table settings."""
    problems: list[str] = []
    for template_name, template in tree.templates().items():
        for name, body in resources(template):
            for policy in ("DeletionPolicy", "UpdateReplacePolicy"):
                if body.get(policy, "Delete") != "Delete":
                    problems.append(f"{template_name}: {name} has {policy} {body[policy]}")
    return problems


def _key_statement(tree: Tree, sid: str) -> dict[str, Any]:
    key = props(next(iter(resources(tree.nested["security"], "AWS::KMS::Key")))[1])
    for item in as_list(key["KeyPolicy"]["Statement"]):
        inner = item["Fn::If"][1] if isinstance(item, dict) and "Fn::If" in item else item
        if isinstance(inner, dict) and inner.get("Sid") == sid:
            return inner
    return {}


def check_key_policy_covers_names(tree: Tree) -> list[str]:
    """In both environments, every role name and log group name the templates create matches the key policy patterns."""
    problems: list[str] = []
    for env in ("dev", "prod"):
        parameters = tree.params[env]["Parameters"]
        values = {name: str(parameters[name]) for name in ("StrippedRegion", "Context", "Workload", "EnvironmentType")}
        values.update({"WebSocketApi": "wsapi1", "GraphQlApi.ApiId": "gqlapi1", "EventsApi.ApiId": "evtapi1"})
        role_pattern = expand_sub(
            sub_text(
                _key_statement(tree, "WorkloadRolesUse").get("Condition", {}).get("ArnLike", {}).get("aws:PrincipalArn")
            )
            or "",
            values,
        ).rsplit("role/", 1)[-1]
        roles = [
            expand_sub(sub_text(props(b).get("RoleName")) or "", values)
            for t in tree.nested.values()
            for _, b in resources(t, "AWS::IAM::Role")
        ]
        problems += [
            f"{env}: role {r} does not match the key policy pattern {role_pattern}"
            for r in roles
            if not fnmatch.fnmatchcase(r, role_pattern)
        ]
        context = (
            _key_statement(tree, "CloudWatchLogsService")
            .get("Condition", {})
            .get("ArnLike", {})
            .get("kms:EncryptionContext:aws:logs:arn")
        )
        patterns = [expand_sub(sub_text(p) or "", values).split("log-group:", 1)[-1] for p in as_list(context)]
        groups = [
            expand_sub(sub_text(props(b).get("LogGroupName")) or "", values)
            for t in tree.nested.values()
            for _, b in resources(t, "AWS::Logs::LogGroup")
        ]
        for group in groups:
            if not any(fnmatch.fnmatchcase(group, pattern) for pattern in patterns):
                problems.append(f"{env}: log group {group} matches no key policy pattern")
        if not roles or not groups:
            problems.append(f"{env}: no roles or log groups were found, the check would be empty")
    return problems


# --------------------------------------------------------------------------
# Fixture table
# --------------------------------------------------------------------------

CASES: dict[str, tuple[Check, tuple[str, ...]]] = {
    "function_wrong_log_group": (
        check_function_wiring,
        ("CalculateFunction: logging is not JSON into CalculateLogGroup",),
    ),
    "function_wrong_role": (check_function_wiring, ("WsHandlerFunction: the role is not WsHandlerRole",)),
    "function_log_group_not_named_after_function": (
        check_function_wiring,
        ("log group WsAuthorizerLogGroup is not named after the function",),
    ),
    "function_role_writes_other_group": (
        check_function_wiring,
        ("OpsPublisherFunction: OpsPublisherRole does not write exactly to OpsPublisherLogGroup",),
    ),
    "function_text_logging": (check_function_wiring, ("CalculateFunction: logging is not JSON",)),
    "function_runtime_old": (check_function_wiring, ("Globals.Function does not set python3.14 on arm64",)),
    "function_architecture_override": (check_function_wiring, ("WsHandlerFunction: overrides Architectures",)),
    "function_tracing_literal": (check_function_wiring, ("tracing does not come from EnableXRay",)),
    "function_authorizer_timeout": (check_function_wiring, ("memory and timeout are not 128 and 5",)),
    "function_layer_missing": (check_function_wiring, ("CalculateFunction: the core layer is missing",)),
    "function_authorizer_layer_missing": (check_function_wiring, ("WsAuthorizerFunction: the core layer is missing",)),
    "layer_retained": (check_function_wiring, ("CoreLayer: not a python3.14 arm64 layer deleted with the stack",)),
    "function_name_wrong": (check_function_wiring, ("CalculateFunction: FunctionName is not",)),
    "source_missing": (
        check_sources_exist,
        ("CalculateFunction: CodeUri ../../../src/services/absent/ does not exist",),
    ),
    "source_schema_missing": (check_sources_exist, ("GraphQlSchema: DefinitionS3Location",)),
    "mapping_without_on_failure": (check_stream_mapping, ("does not send failed batches to OpsPublisherDlqArn",)),
    "mapping_whole_batch": (check_stream_mapping, ("does not report batch item failures",)),
    "mapping_dlq_wrong": (check_stream_mapping, ("does not send failed batches to OpsPublisherDlqArn",)),
    "mapping_retries_unbounded": (check_stream_mapping, ("does not bisect and retry exactly three times",)),
    "mapping_wrong_stream": (check_stream_mapping, ("the mapping does not read CalculationsStreamArn",)),
    "mapping_unfiltered": (check_stream_mapping, ("not filtered to INSERT events",)),
    "mapping_role_other_queue": (
        check_stream_mapping,
        ("the publisher role does not send to the queue of the mapping",),
    ),
    "mapping_role_other_stream": (
        check_stream_mapping,
        ("the publisher role does not read the stream of the mapping",),
    ),
    "mapping_event_removed": (check_stream_mapping, ("the publisher has no DynamoDB stream event",)),
    "ws_route_unknown": (check_websocket_wiring, ("routes are",)),
    "ws_integration_to_authorizer": (
        check_websocket_wiring,
        ("WsHandlerIntegration: not a proxy integration of WsHandlerFunction",),
    ),
    "ws_authorizer_uri_wrong": (check_websocket_wiring, ("WsAuthorizer: the URI is not WsAuthorizerFunction",)),
    "ws_permission_wrong_function": (
        check_websocket_wiring,
        ("WsHandlerInvokePermission: not apigateway invoking WsHandlerFunction",),
    ),
    "ws_permission_source_open": (check_websocket_wiring, ("WsAuthorizerInvokePermission: SourceArn is not limited",)),
    "ws_permission_other_principal": (
        check_websocket_wiring,
        ("WsAuthorizerInvokePermission: not apigateway invoking",),
    ),
    "ws_route_response_missing": (check_websocket_wiring, ("DefaultRoute: no route response selected with $default",)),
    "ws_route_target_wrong": (check_websocket_wiring, ("DisconnectRoute: the target is not WsHandlerIntegration",)),
    "ws_selection_expression": (check_websocket_wiring, ("WebSocketApi: not a WebSocket API selecting on",)),
    "graphql_resolver_wrong_source": (
        check_graphql_and_events_wiring,
        ("HistoryResolver: not Query.history on the calculations data source",),
    ),
    "graphql_resolver_without_schema_wait": (
        check_graphql_and_events_wiring,
        ("CalculateResolver: does not wait for the schema",),
    ),
    "graphql_schema_other_api": (check_graphql_and_events_wiring, ("GraphQlSchema: does not belong to GraphQlApi",)),
    "graphql_data_source_role": (
        check_graphql_and_events_wiring,
        ("CalculateDataSource: not a AWS_LAMBDA source with GraphQlDataSourceRole",),
    ),
    "graphql_data_source_function": (
        check_graphql_and_events_wiring,
        ("CalculateDataSource: does not invoke CalculateFunction",),
    ),
    "graphql_log_group_literal": (
        check_graphql_and_events_wiring,
        ("GraphQL: the log group is not /aws/appsync/apis/<api id>",),
    ),
    "graphql_logs_policy_other_group": (
        check_graphql_and_events_wiring,
        ("GraphQL: the role policy does not write exactly to GraphQlLogGroup",),
    ),
    "graphql_logs_policy_other_role": (
        check_graphql_and_events_wiring,
        ("GraphQL: the role policy is not attached to GraphQlLogsRole",),
    ),
    "graphql_logs_role_other": (
        check_graphql_and_events_wiring,
        ("GraphQL: the API does not log through GraphQlLogsRole",),
    ),
    "events_log_group_literal": (
        check_graphql_and_events_wiring,
        ("Events: the log group is not /aws/appsync/apis/<api id>",),
    ),
    "events_logs_role_other": (
        check_graphql_and_events_wiring,
        ("Events: the API does not log through EventsLogsRole",),
    ),
    "events_policy_other_group": (
        check_graphql_and_events_wiring,
        ("Events: the role policy does not write exactly to EventsLogGroup",),
    ),
    "events_namespace_without_dependency": (
        check_graphql_and_events_wiring,
        ("OpsNamespace: does not wait for the logs role policy",),
    ),
    "events_namespace_name": (check_graphql_and_events_wiring, ("OpsNamespace: not the ops namespace of EventsApi",)),
    "events_namespace_without_handlers": (check_graphql_and_events_wiring, ("OpsNamespace: no inline handlers",)),
    "outputs_extra": (check_root_outputs, ("output SupportEmail is not expected",)),
    "outputs_missing": (check_root_outputs, ("output GraphQlUrl is missing",)),
    "outputs_client_is_web": (check_root_outputs, ("output UserPoolClientId has the wrong value",)),
    "outputs_custom_url_unconditional": (check_root_outputs, ("output WebSocketCustomUrl is not conditional",)),
    "outputs_wrong_source": (check_root_outputs, ("output EventsRealtimeDomain has the wrong value",)),
    "domain_unconditional": (check_custom_domain, ("WsApiMapping: is not conditional on UseCustomDomain",)),
    "domain_tls_old": (check_custom_domain, ("not a regional TLS 1.2 domain",)),
    "domain_ssm_name_wrong": (
        check_custom_domain,
        ("WsDnsNameParameter: the parameter name is not the contract path for dns-name",),
    ),
    "domain_certificate_literal": (check_custom_domain, ("host name and certificate do not come from the parameters",)),
    "domain_condition_inverted": (check_custom_domain, ("api: UseCustomDomain is not EnableWsCustomDomain = true",)),
    "domain_root_condition_inverted": (check_custom_domain, ("root: UseCustomDomain is not",)),
    "domain_mapping_other_stage": (check_custom_domain, ("WsApiMapping: does not map the WebSocket API stage",)),
    "flow_alarm_topic_literal": (check_parameter_flow, ("ApiStack.AlarmTopicArn is",)),
    "flow_key_wrong_output": (check_parameter_flow, ("DataStack.KmsKeyArn is",)),
    "flow_boundary_to_security": (check_parameter_flow, ("SecurityStack receives PermissionsBoundaryName",)),
    "flow_deploy_role_to_api": (check_parameter_flow, ("ApiStack receives DeployRoleName",)),
    "flow_naming_parameter_literal": (
        check_parameter_flow,
        ("OpsStack: the naming parameter Workload is not passed unchanged",),
    ),
    "flow_queue_wrong_output": (check_parameter_flow, ("ApiStack.OpsPublisherDlqArn is",)),
    "deletion_retained_table": (check_deletion_policies, ("data: CalculationsTable has DeletionPolicy Retain",)),
    "deletion_snapshot_replace": (check_deletion_policies, ("security: MainKmsKey has UpdateReplacePolicy Retain",)),
    "deletion_root_stack_retained": (check_deletion_policies, ("root: DataStack has DeletionPolicy Retain",)),
    "key_pattern_role_prefix": (
        check_key_policy_covers_names,
        ("dev: role iamr-useast2-oecalc-ws-calculate-dev does not match the key policy pattern",),
    ),
    "key_pattern_lambda_group": (
        check_key_policy_covers_names,
        ("log group /aws/lambda/fnc-useast2-oecalc-ws-handler-prod matches no key policy pattern",),
    ),
    "key_pattern_access_group": (
        check_key_policy_covers_names,
        ("log group /aws/apigateway/apig-useast2-oecalc-ws-dev matches no key policy pattern",),
    ),
    "key_pattern_appsync_groups": (
        check_key_policy_covers_names,
        ("log group /aws/appsync/apis/gqlapi1 matches no key policy pattern",),
    ),
    "key_pattern_execution_group": (
        check_key_policy_covers_names,
        ("log group /aws/apigateway/wsapi1/prod matches no key policy pattern",),
    ),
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
