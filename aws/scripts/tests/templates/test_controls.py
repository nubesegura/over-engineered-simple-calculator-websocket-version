"""Control tests: encryption, roles, policies, alarms, tables, the stage record and the root Rules.

Each check returns violations; it passes on the real tree and reports the listed
messages on the tree with one planted defect (``fixtures/templates/controls``).
The root Rules are proven offline with the evaluator of the conftest: it resolves
the Rules functions the root uses and the parameter patterns, so a bad case is
"refused" exactly when an assertion fails or a pattern does not match. The first
change set in the cloud is the only proof by the real CloudFormation engine and
stays a pending step. Termination protection of the prod root is a deployment
setting that no template carries, so it is not testable here. Offline only.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from conftest import (
    Check,
    Tree,
    as_list,
    fixture_names,
    is_ref,
    parameter_problem,
    props,
    refusals,
    refused_by_rule,
    resolved_values,
    resources,
    run_planted,
    statements,
    sub_text,
    tree_functions,
    walk,
)

MODULE = "controls"
BOUNDARY = {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/${PermissionsBoundaryName}"}
KEY_REF = {"Ref": "KmsKeyArn"}
FUNCTION_VARIABLES: dict[str, dict[str, Any]] = {
    "CalculateFunction": {
        "TABLE_CALCULATIONS": {"Ref": "CalculationsTableName"},
        "TABLE_IDEMPOTENCY": {"Ref": "IdempotencyTableName"},
        "POWERTOOLS_SERVICE_NAME": "calculate",
        "LOG_LEVEL": "INFO",
    },
    "WsAuthorizerFunction": {
        "USER_POOL_ID": {"Ref": "CognitoUserPoolId"},
        "ALLOWED_CLIENT_IDS": {"Fn::Join": [",", [{"Ref": "CognitoAppClientId"}, {"Ref": "CognitoPublicAppClientId"}]]},
        "ACCEPT_QUERY_TOKEN": {"Fn::If": ["IsQueryTokenAccepted", "true", {"Ref": "AWS::NoValue"}]},
        "POWERTOOLS_SERVICE_NAME": "ws-authorizer",
        "LOG_LEVEL": "INFO",
    },
    "WsHandlerFunction": {
        "TABLE_CALCULATIONS": {"Ref": "CalculationsTableName"},
        "TABLE_IDEMPOTENCY": {"Ref": "IdempotencyTableName"},
        "EVENTS_HTTP_DOMAIN": {"Ref": "EventsHttpDomain"},
        "POWERTOOLS_SERVICE_NAME": "ws-handler",
        "LOG_LEVEL": "INFO",
    },
    "OpsPublisherFunction": {
        "TABLE_CALCULATIONS": {"Ref": "CalculationsTableName"},
        "TABLE_IDEMPOTENCY": {"Ref": "IdempotencyTableName"},
        "EVENTS_HTTP_DOMAIN": {"Ref": "EventsHttpDomain"},
        "POWERTOOLS_SERVICE_NAME": "ops-publisher",
        "LOG_LEVEL": "INFO",
    },
}
_LOGS = {"logs:CreateLogStream", "logs:PutLogEvents"}
_XRAY = {"xray:PutTraceSegments", "xray:PutTelemetryRecords"}
_KMS = {"kms:Decrypt", "kms:GenerateDataKey"}
_ITEMS = {"dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"}
ROLE_ACTIONS: dict[str, set[str]] = {
    "CalculateRole": _LOGS | _XRAY | _KMS | _ITEMS,
    "WsAuthorizerRole": _LOGS | _XRAY | _KMS,
    "WsHandlerRole": _LOGS | _XRAY | _KMS | _ITEMS | {"appsync:EventPublish"},
    "OpsPublisherRole": _LOGS
    | _XRAY
    | _KMS
    | {"dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:ListStreams"}
    | {"appsync:EventPublish", "sqs:SendMessage"},
    "GraphQlDataSourceRole": {"dynamodb:Query", "lambda:InvokeFunction", "kms:Decrypt"},
    "GraphQlLogsRole": _LOGS | {"kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"},
    "EventsLogsRole": _LOGS | {"kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*"},
}
ACCESS_LOG_FIELDS = {
    "requestId": "$context.requestId",
    "requestTimeEpoch": "$context.requestTimeEpoch",
    "connectionId": "$context.connectionId",
    "eventType": "$context.eventType",
    "routeKey": "$context.routeKey",
    "status": "$context.status",
    "integrationLatency": "$context.integrationLatency",
    "authorizeStatus": "$context.authorize.status",
    "subPrefix": "$context.authorizer.subPrefix",
}
ALLOWED_SKIPS = {
    "CKV_AWS_28": "AWS::DynamoDB::Table",
    "CKV_AWS_115": "AWS::Serverless::Function",
    "CKV_AWS_116": "AWS::Serverless::Function",
    "CKV_AWS_117": "AWS::Serverless::Function",
    "CKV_AWS_173": "AWS::Serverless::Function",
    "CKV2_AWS_33": "AWS::AppSync::GraphQLApi",
}
ALLOWED_SKIP_ROWS = {
    "CKV_AWS_28": "DDB-CKV28-SKIPS",
    "CKV_AWS_115": "LAMBDA-CONCURRENCY-QUOTA",
    "CKV_AWS_116": "WS-CKV-SKIPS",
    "CKV_AWS_117": "WS-CKV-SKIPS",
    "CKV_AWS_173": "WS-CKV-SKIPS",
    "CKV2_AWS_33": "APPSYNC-WAF",
}


def _all_nested(tree: Tree, resource_type: str) -> list[tuple[str, str, dict[str, Any]]]:
    return [(t, n, b) for t, template in tree.nested.items() for n, b in resources(template, resource_type)]


# --------------------------------------------------------------------------
# Checks: encryption, roles, policies
# --------------------------------------------------------------------------


def check_key_everywhere(tree: Tree) -> list[str]:
    """Both tables, the queue, the topic and every log group use the environment key; groups keep the retention."""
    problems: list[str] = []
    tables = _all_nested(tree, "AWS::DynamoDB::Table")
    if len(tables) != 2:
        problems.append(f"expected two tables, found {len(tables)}")
    for template, name, body in tables:
        sse = props(body).get("SSESpecification") or {}
        if sse.get("SSEEnabled") is not True or sse.get("SSEType") != "KMS" or sse.get("KMSMasterKeyId") != KEY_REF:
            problems.append(f"{template}: table {name} is not encrypted with the environment key")
    queues = _all_nested(tree, "AWS::SQS::Queue")
    if len(queues) != 1:
        problems.append(f"expected one queue, found {len(queues)}")
    for template, name, body in queues:
        if props(body).get("KmsMasterKeyId") != KEY_REF:
            problems.append(f"{template}: queue {name} is not encrypted with the environment key")
    topics = _all_nested(tree, "AWS::SNS::Topic")
    if len(topics) != 1:
        problems.append(f"expected one topic, found {len(topics)}")
    for template, name, body in topics:
        if props(body).get("KmsMasterKeyId") != KEY_REF:
            problems.append(f"{template}: topic {name} is not encrypted with the environment key")
    groups = _all_nested(tree, "AWS::Logs::LogGroup")
    if len(groups) != 8:
        problems.append(f"expected eight log groups, found {len(groups)}")
    for template, name, body in groups:
        if props(body).get("KmsKeyId") != KEY_REF:
            problems.append(f"{template}: log group {name} is not encrypted with the environment key")
        if not is_ref(props(body).get("RetentionInDays"), "LogRetentionDays"):
            problems.append(f"{template}: log group {name} retention does not come from LogRetentionDays")
    return problems


def check_roles(tree: Tree) -> list[str]:
    """Seven roles: boundary, one-hour sessions, trust limited to the account, inline policies only."""
    problems: list[str] = []
    roles = _all_nested(tree, "AWS::IAM::Role")
    if {name for _, name, _ in roles} != set(ROLE_ACTIONS):
        problems.append(f"roles are {sorted(name for _, name, _ in roles)}, expected {sorted(ROLE_ACTIONS)}")
    for template, name, body in roles:
        role = props(body)
        if role.get("PermissionsBoundary") != BOUNDARY:
            problems.append(f"{template}: role {name} has no permissions boundary from PermissionsBoundaryName")
        if role.get("MaxSessionDuration") != 3600:
            problems.append(f"{template}: role {name} session is not one hour")
        if "ManagedPolicyArns" in role:
            problems.append(f"{template}: role {name} attaches managed policies")
        trust = statements(role.get("AssumeRolePolicyDocument") or {})
        if len(trust) != 1 or trust[0].get("Action") != "sts:AssumeRole" or trust[0].get("Effect") != "Allow":
            problems.append(f"{template}: role {name} trust is not a single Allow of sts:AssumeRole")
        elif not is_ref(
            (trust[0].get("Condition") or {}).get("StringEquals", {}).get("aws:SourceAccount"), "AWS::AccountId"
        ):
            problems.append(f"{template}: role {name} trust has no aws:SourceAccount condition")
        elif set(trust[0].get("Principal") or {}) != {"Service"}:
            problems.append(f"{template}: role {name} trusts something other than a service")
    return problems


def _role_documents(tree: Tree) -> dict[str, list[dict[str, Any]]]:
    """Policy statements granted to each role, from inline policies and from role policies."""
    documents: dict[str, list[dict[str, Any]]] = {}
    for template in tree.nested.values():
        for name, body in resources(template, "AWS::IAM::Role"):
            for policy in as_list(props(body).get("Policies")):
                documents.setdefault(name, []).extend(statements(policy.get("PolicyDocument") or {}))
        for _, body in resources(template, "AWS::IAM::RolePolicy"):
            target = props(body).get("RoleName") or {}
            documents.setdefault(str(target.get("Ref")), []).extend(statements(props(body).get("PolicyDocument") or {}))
    return documents


def check_role_permissions(tree: Tree) -> list[str]:
    """Each role holds exactly its own actions; no wildcard action; a wildcard resource only for X-Ray;
    every key statement names the key and is bound to the services that hold the data."""
    problems: list[str] = []
    documents = _role_documents(tree)
    for role, expected in ROLE_ACTIONS.items():
        granted: set[str] = set()
        for statement in documents.get(role, []):
            actions = {str(a) for a in as_list(statement.get("Action"))}
            granted |= actions
            if (
                statement.get("Effect") != "Allow"
                or "NotAction" in statement
                or "NotResource" in statement
                or "Principal" in statement
            ):
                problems.append(f"{role}: statement {statement.get('Sid')} is not a plain identity Allow")
            if any(a == "*" or a.endswith(":*") for a in actions):
                problems.append(f"{role}: statement {statement.get('Sid')} has a wildcard action")
            resource = statement.get("Resource")
            if resource == "*" and not all(a.startswith("xray:") for a in actions):
                problems.append(f"{role}: statement {statement.get('Sid')} has a wildcard resource")
            if any(a.startswith("kms:") for a in actions):
                if resource != KEY_REF:
                    problems.append(f"{role}: statement {statement.get('Sid')} does not name the key ARN")
                if not (statement.get("Condition") or {}).get("StringEquals", {}).get("kms:ViaService"):
                    problems.append(f"{role}: statement {statement.get('Sid')} has no kms:ViaService condition")
        if granted != expected:
            problems.append(f"{role}: actions differ by {sorted(granted ^ expected)}")
    return problems


def check_queue_and_topic_policies(tree: Tree) -> list[str]:
    """The queue policy only denies plain HTTP; the topic policy allows CloudWatch of this account and denies HTTP."""
    problems: list[str] = []
    queue_policies = [props(b) for _, _, b in _all_nested(tree, "AWS::SQS::QueuePolicy")]
    if len(queue_policies) != 1:
        return [f"expected one queue policy, found {len(queue_policies)}"]
    for statement in statements(queue_policies[0].get("PolicyDocument") or {}):
        if statement.get("Effect") == "Allow":
            problems.append("queue policy allows something; the publisher role writes through IAM")
    queue_statements = statements(queue_policies[0]["PolicyDocument"])
    if not any(
        s.get("Effect") == "Deny"
        and s.get("Principal") == "*"
        and (s.get("Condition") or {}).get("Bool", {}).get("aws:SecureTransport") == "false"
        for s in queue_statements
    ):
        problems.append("queue policy does not deny non-TLS requests")
    topic_policies = [props(b) for _, _, b in _all_nested(tree, "AWS::SNS::TopicPolicy")]
    if len(topic_policies) != 1:
        return [*problems, f"expected one topic policy, found {len(topic_policies)}"]
    topic_statements = statements(topic_policies[0].get("PolicyDocument") or {})
    allows = [s for s in topic_statements if s.get("Effect") == "Allow"]
    if (
        len(allows) != 1
        or allows[0].get("Principal") != {"Service": "cloudwatch.amazonaws.com"}
        or allows[0].get("Action") != "sns:Publish"
    ):
        problems.append("topic policy does not allow exactly sns:Publish for CloudWatch")
    elif not is_ref(
        (allows[0].get("Condition") or {}).get("StringEquals", {}).get("aws:SourceAccount"), "AWS::AccountId"
    ):
        problems.append("topic policy allow has no aws:SourceAccount condition")
    if not any(
        s.get("Effect") == "Deny"
        and s.get("Principal") == "*"
        and (s.get("Condition") or {}).get("Bool", {}).get("aws:SecureTransport") == "false"
        for s in topic_statements
    ):
        problems.append("topic policy does not deny non-TLS requests")
    return problems


def _mentions_support_email(node: Any) -> int:
    count = 0
    for child in walk(node):
        if isinstance(child, dict):
            if child == {"Ref": "SupportEmail"}:
                count += 1
            text = sub_text(child)
            if text is not None and "${SupportEmail" in text:
                count += 1
    return count


def check_support_email(tree: Tree) -> list[str]:
    """SupportEmail has NoEcho where declared, one use in the root and one in the ops template, no other use.

    The root rule that refuses an empty value reads the parameter; it is a check, not a use of the value."""
    problems: list[str] = []
    expected_uses = {"root": 1, "ops": 1, "security": 0, "data": 0, "api": 0}
    for name, template in tree.templates().items():
        body = {key: value for key, value in template.items() if key not in ("Parameters", "Rules")}
        uses = _mentions_support_email(body)
        if uses != expected_uses[name]:
            problems.append(f"{name}: SupportEmail is used {uses} times, expected {expected_uses[name]}")
        declared = (template.get("Parameters") or {}).get("SupportEmail")
        if name in ("root", "ops") and (declared or {}).get("NoEcho") is not True:
            problems.append(f"{name}: SupportEmail is not declared with NoEcho")
        if name not in ("root", "ops") and declared is not None:
            problems.append(f"{name}: declares SupportEmail")
    subscriptions = _all_nested(tree, "AWS::SNS::Subscription")
    if len(subscriptions) != 1 or props(subscriptions[0][2]).get("Protocol") != "email":
        problems.append("expected one subscription with the email protocol")
    elif not is_ref(props(subscriptions[0][2]).get("Endpoint"), "SupportEmail"):
        problems.append("the subscription endpoint is not SupportEmail")
    return problems


def check_lambda_environment(tree: Tree) -> list[str]:
    """Exactly the variable set of each function; nothing holds an address, an ARN or an account id."""
    problems: list[str] = []
    functions = tree_functions(tree)
    if set(functions) != set(FUNCTION_VARIABLES):
        problems.append(f"functions are {sorted(functions)}, expected {sorted(FUNCTION_VARIABLES)}")
    glob = (tree.nested["api"].get("Globals") or {}).get("Function") or {}
    if "Environment" in glob:
        problems.append("Globals.Function sets environment variables")
    for name, expected in FUNCTION_VARIABLES.items():
        variables = ((props(functions.get(name, {})).get("Environment")) or {}).get("Variables") or {}
        if set(variables) != set(expected):
            problems.append(f"{name}: variables differ by {sorted(set(variables) ^ set(expected))}")
        for key, value in expected.items():
            if key in variables and variables[key] != value:
                problems.append(f"{name}: {key} is not {value!r}")
        for node in walk(variables):
            text = json.dumps(node)
            if re.search(r"SupportEmail|AWS::AccountId|arn:|Arn\"", text):
                problems.append(f"{name}: a variable holds an address, an ARN or an account id")
                break
    return problems


def check_websocket_stage(tree: Tree) -> list[str]:
    """The stage settings and the nine-field access record, with the log groups it writes to."""
    problems: list[str] = []
    api = tree.nested["api"]
    stages = list(resources(api, "AWS::ApiGatewayV2::Stage"))
    if len(stages) != 1:
        return [f"expected one stage, found {len(stages)}"]
    stage = props(stages[0][1])
    if stage.get("AutoDeploy") is not True or not is_ref(stage.get("StageName"), "EnvironmentType"):
        problems.append("stage is not an auto-deployed stage named after the environment")
    default = stage.get("DefaultRouteSettings") or {}
    connect = (stage.get("RouteSettings") or {}).get("$connect") or {}
    for label, settings, rate, burst in (
        ("default route", default, "WsThrottlingRateLimit", "WsThrottlingBurstLimit"),
        ("$connect", connect, "ConnectThrottlingRateLimit", "ConnectThrottlingBurstLimit"),
    ):
        if settings.get("LoggingLevel") != "ERROR":
            problems.append(f"{label}: LoggingLevel is not ERROR")
        if settings.get("DataTraceEnabled") is not False:
            problems.append(f"{label}: DataTraceEnabled is not false")
        if not is_ref(settings.get("ThrottlingRateLimit"), rate) or not is_ref(
            settings.get("ThrottlingBurstLimit"), burst
        ):
            problems.append(f"{label}: throttles do not come from {rate} and {burst}")
    access = stage.get("AccessLogSettings") or {}
    if access.get("DestinationArn") != {"Fn::GetAtt": ["WebSocketAccessLogGroup", "Arn"]}:
        problems.append("access logs do not go to WebSocketAccessLogGroup")
    try:
        record = json.loads(str(access.get("Format")))
    except ValueError:
        return [*problems, "the access log format is not JSON"]
    if set(record) != set(ACCESS_LOG_FIELDS):
        problems.append(f"access log keys differ by {sorted(set(record) ^ set(ACCESS_LOG_FIELDS))}")
    for key, expected in ACCESS_LOG_FIELDS.items():
        if key in record and record[key] != expected:
            problems.append(f"access log field {key} is {record[key]!r}, expected {expected!r}")
    for variable in re.findall(r"\$context\.[A-Za-z.]+", str(access.get("Format"))):
        if variable not in ACCESS_LOG_FIELDS.values():
            problems.append(f"access log uses the forbidden variable {variable}")
    execution = props(api["Resources"].get("WebSocketExecutionLogGroup") or {})
    if sub_text(execution.get("LogGroupName")) != "/aws/apigateway/${WebSocketApi}/${EnvironmentType}":
        problems.append("the execution log group is not /aws/apigateway/<api id>/<stage>")
    if "WebSocketExecutionLogGroup" not in as_list(stages[0][1].get("DependsOn")):
        problems.append("the stage does not depend on the execution log group")
    return problems


def check_alarms(tree: Tree) -> list[str]:
    """Four Errors alarms, one metric-math Throttles alarm over the four functions, one DLQ alarm; all to the topic."""
    problems: list[str] = []
    api, ops = tree.nested["api"], tree.nested["ops"]
    functions = set(FUNCTION_VARIABLES)
    errors: dict[str, list[str]] = {}
    throttles: list[dict[str, Any]] = []
    for name, body in resources(api, "AWS::CloudWatch::Alarm"):
        alarm = props(body)
        if alarm.get("AlarmActions") != [{"Ref": "AlarmTopicArn"}]:
            problems.append(f"{name}: does not notify the alerts topic")
        if alarm.get("MetricName") == "Errors":
            dimension = (as_list(alarm.get("Dimensions")) or [{}])[0].get("Value") or {}
            errors.setdefault(str(dimension.get("Ref")), []).append(name)
            if (
                alarm.get("Namespace") != "AWS/Lambda"
                or alarm.get("Threshold") != 0
                or alarm.get("ComparisonOperator") != "GreaterThanThreshold"
            ):
                problems.append(f"{name}: is not 'Errors above zero'")
        elif "Metrics" in alarm:
            throttles.append(alarm)
        else:
            problems.append(f"{name}: is neither an Errors alarm nor the Throttles alarm")
    if set(errors) != functions or any(len(v) != 1 for v in errors.values()):
        problems.append(f"Errors alarms cover {sorted(errors)}, expected one for each of {sorted(functions)}")
    if len(throttles) != 1:
        problems.append(f"expected one metric-math alarm, found {len(throttles)}")
    else:
        metrics = throttles[0]["Metrics"]
        stats = [m for m in metrics if "MetricStat" in m]
        covered = {(m["MetricStat"]["Metric"]["Dimensions"][0]["Value"] or {}).get("Ref") for m in stats}
        if covered != functions or any(m["MetricStat"]["Metric"]["MetricName"] != "Throttles" for m in stats):
            problems.append("the Throttles alarm does not read Throttles of the four functions")
        results = [m for m in metrics if m.get("ReturnData", True) is True]
        expression = str(results[0].get("Expression")) if len(results) == 1 else ""
        if not all(m["Id"] in expression for m in stats) or throttles[0].get("Threshold") != 0:
            problems.append("the Throttles expression does not add the four metrics above zero")
    dlq = [props(b) for _, b in resources(ops, "AWS::CloudWatch::Alarm")]
    if len(dlq) != 1:
        problems.append(f"expected one alarm in the ops stack, found {len(dlq)}")
    else:
        alarm = dlq[0]
        if alarm.get("MetricName") != "ApproximateNumberOfMessagesVisible" or alarm.get("Threshold") != 1:
            problems.append("the DLQ alarm is not 'visible messages at least one'")
        if alarm.get("ComparisonOperator") != "GreaterThanOrEqualToThreshold" or alarm.get("AlarmActions") != [
            {"Ref": "AlertsTopic"}
        ]:
            problems.append("the DLQ alarm does not notify the alerts topic on a count of one or more")
    return problems


def check_tables(tree: Tree) -> list[str]:
    """Calculations table: stream, protection, insights and PITR from parameters. Idempotency table: TTL only."""
    problems: list[str] = []
    data = tree.nested["data"]
    calc = props(data["Resources"].get("CalculationsTable") or {})
    idem = props(data["Resources"].get("IdempotencyTable") or {})
    for name, table in (("CalculationsTable", calc), ("IdempotencyTable", idem)):
        if table.get("BillingMode") != "PAY_PER_REQUEST":
            problems.append(f"{name}: billing mode is not on demand")
        protection = table.get("DeletionProtectionEnabled")
        if protection != {"Fn::If": ["IsDeletionProtectionEnabled", True, False]}:
            problems.append(f"{name}: deletion protection does not come from TableDeletionProtection")
    if (calc.get("StreamSpecification") or {}).get("StreamViewType") != "NEW_IMAGE":
        problems.append("CalculationsTable: the stream is not NEW_IMAGE")
    if (calc.get("PointInTimeRecoverySpecification") or {}).get("PointInTimeRecoveryEnabled") != {
        "Fn::If": ["IsPitrEnabled", True, False]
    }:
        problems.append("CalculationsTable: point-in-time recovery does not come from TablePointInTimeRecovery")
    if (calc.get("ContributorInsightsSpecification") or {}).get("Enabled") != {
        "Fn::If": ["IsContributorInsightsEnabled", True, False]
    }:
        problems.append("CalculationsTable: Contributor Insights does not come from TableContributorInsights")
    if "TimeToLiveSpecification" in calc:
        problems.append("CalculationsTable: has a time to live")
    ttl = idem.get("TimeToLiveSpecification") or {}
    if ttl.get("Enabled") is not True or ttl.get("AttributeName") != "expiration":
        problems.append("IdempotencyTable: the 24-hour record expiry is not enabled")
    if "PointInTimeRecoverySpecification" in idem:
        problems.append("IdempotencyTable: has point-in-time recovery (recorded exception: none)")
    if "ContributorInsightsSpecification" in idem:
        problems.append("IdempotencyTable: has Contributor Insights (recorded exception: none)")
    return problems


def check_checkov_skips(tree: Tree) -> list[str]:
    """Inline skips only for recorded ids and the resource types they were accepted for.

    Each skip carries a reason that starts with its deviation row id.
    """
    problems: list[str] = []
    for template_name, template in tree.templates().items():
        for name, body in resources(template):
            for skip in ((body.get("Metadata") or {}).get("checkov") or {}).get("skip") or []:
                skip_id = skip.get("id")
                if skip_id not in ALLOWED_SKIPS:
                    problems.append(f"{template_name}: {name} skips {skip_id}, which is not a recorded deviation")
                elif body.get("Type") != ALLOWED_SKIPS[skip_id]:
                    problems.append(f"{template_name}: {name} skips {skip_id} on a {body.get('Type')}")
                comment = str(skip.get("comment") or "").strip()
                if not comment:
                    problems.append(f"{template_name}: {name} skip {skip_id} has no comment")
                elif not comment.startswith(f"{ALLOWED_SKIP_ROWS.get(skip_id, '?')} - "):
                    problems.append(f"{template_name}: {name} skip {skip_id} comment lacks its deviation row id")
    return problems


# --------------------------------------------------------------------------
# Checks: Rules and prod protection
# --------------------------------------------------------------------------

BAD_CASES: tuple[tuple[str, str, str, dict[str, str]], ...] = (
    ("SupportEmailPresent", "dev", "empty SupportEmail", {"SupportEmail": ""}),
    ("SupportEmailPresent", "prod", "empty SupportEmail", {"SupportEmail": ""}),
    ("ProdNoQueryToken", "prod", "query token accepted", {"AcceptQueryToken": "true"}),
    ("NonDevNoCustomDomain", "prod", "custom domain on", {"EnableWsCustomDomain": "true"}),
    (
        "NonDevNoCustomDomain",
        "prod",
        "certificate set",
        {"WsCertificateArn": "arn:aws:acm:us-east-2:123456789012:certificate/00000000-0000-0000-0000-000000000000"},
    ),
    ("NonDevNoCustomDomain", "prod", "domain set", {"WsDomainName": "wss.example.invalid"}),
    ("CustomDomainNeedsBoth", "dev", "domain on without certificate", {"WsCertificateArn": ""}),
    ("CustomDomainNeedsBoth", "dev", "domain on without host name", {"WsDomainName": ""}),
    ("ProdInvariants", "prod", "no deletion protection", {"TableDeletionProtection": "false"}),
    ("ProdInvariants", "prod", "no point-in-time recovery", {"TablePointInTimeRecovery": "false"}),
    ("ProdInvariants", "prod", "no Contributor Insights", {"TableContributorInsights": "false"}),
    ("ProdInvariants", "prod", "no X-Ray", {"EnableXRay": "false"}),
    ("ProdInvariants", "prod", "7-day key window", {"KmsDeletionWindowDays": "7"}),
    ("ProdInvariants", "prod", "14-day retention", {"LogRetentionDays": "14"}),
    ("ProdInvariants", "prod", "30-day retention", {"LogRetentionDays": "30"}),
    ("ProdInvariants", "prod", "60-day retention", {"LogRetentionDays": "60"}),
    ("DevInvariants", "dev", "deletion protection in dev", {"TableDeletionProtection": "true"}),
)
GOOD_CASES: tuple[tuple[str, str, dict[str, str]], ...] = (
    ("dev", "files as they are", {}),
    ("dev", "custom domain off", {"EnableWsCustomDomain": "false", "WsCertificateArn": "", "WsDomainName": ""}),
    ("prod", "files as they are", {}),
    ("prod", "longer retention", {"LogRetentionDays": "365"}),
)


def check_rules_refuse_bad_cases(tree: Tree) -> list[str]:
    """Each bad case is refused by the named rule, and the good cases pass every rule and pattern."""
    problems: list[str] = []
    for rule, env, label, overrides in BAD_CASES:
        if not refused_by_rule(tree, env, rule, overrides):
            problems.append(f"{env}: rule {rule} does not refuse: {label}")
    for env, label, overrides in GOOD_CASES:
        values = resolved_values(tree.root, tree.params[env]["Parameters"], env, overrides)
        if refusals(tree.root, values):
            problems.append(f"{env}: the rules refuse a good case: {label}: {refusals(tree.root, values)}")
    return problems


def check_rule_names(tree: Tree) -> list[str]:
    """The seven rules exist, with their conditions."""
    rules = tree.root.get("Rules") or {}
    expected = {
        "IdentityPresent": None,
        "SupportEmailPresent": None,
        "ProdNoQueryToken": {"Fn::Equals": [{"Ref": "EnvironmentType"}, "prod"]},
        "NonDevNoCustomDomain": {"Fn::Not": [{"Fn::Equals": [{"Ref": "EnvironmentType"}, "dev"]}]},
        "CustomDomainNeedsBoth": {"Fn::Equals": [{"Ref": "EnableWsCustomDomain"}, "true"]},
        "ProdInvariants": {"Fn::Equals": [{"Ref": "EnvironmentType"}, "prod"]},
        "DevInvariants": {"Fn::Equals": [{"Ref": "EnvironmentType"}, "dev"]},
    }
    problems = [f"rule {name} is missing" for name in expected if name not in rules]
    problems += [
        f"rule {name}: RuleCondition is not {condition}"
        for name, condition in expected.items()
        if name in rules and rules[name].get("RuleCondition") != condition
    ]
    problems += [f"unexpected rule {name}" for name in rules if name not in expected]
    return problems


def check_parameter_files_pass_rules(tree: Tree) -> list[str]:
    """The two committed parameter files, with the deploy-time sample values, satisfy every pattern and rule."""
    problems: list[str] = []
    for env in ("dev", "prod"):
        values = resolved_values(tree.root, tree.params[env]["Parameters"], env, {})
        problems += [f"{env}: {problem}" for problem in refusals(tree.root, values)]
    return problems


def check_stack_policies(tree: Tree) -> list[str]:
    """Prod policies allow updates and deny replace and delete of the key, alias, both tables and four stacks."""
    problems: list[str] = []
    protected = {
        "root": ("SecurityStack", "DataStack", "OpsStack", "ApiStack"),
        "security": ("MainKmsKey", "MainKmsKeyAlias"),
        "data": ("CalculationsTable", "IdempotencyTable"),
    }
    owners = {"root": tree.root, "security": tree.nested["security"], "data": tree.nested["data"]}
    for name, ids in protected.items():
        policy = tree.policies[name]
        allowed = any(
            s.get("Effect") == "Allow"
            and as_list(s.get("Action")) == ["Update:*"]
            and as_list(s.get("Resource")) == ["*"]
            and s.get("Principal") == "*"
            for s in statements(policy)
        )
        if not allowed:
            problems.append(f"{name}: no statement allows Update:* on *")
        denied: set[str] = set()
        for statement in statements(policy):
            if statement.get("Effect") == "Deny" and set(as_list(statement.get("Action"))) == {
                "Update:Replace",
                "Update:Delete",
            }:
                denied |= {str(r).removeprefix("LogicalResourceId/") for r in as_list(statement.get("Resource"))}
        problems += [
            f"{name}: replace and delete of {logical_id} are not denied"
            for logical_id in ids
            if logical_id not in denied
        ]
        problems += [
            f"{name}: denies {logical_id}, which is not protected here" for logical_id in sorted(denied - set(ids))
        ]
        problems += [
            f"{name}: {logical_id} is not a resource of the template"
            for logical_id in ids
            if logical_id not in owners[name]["Resources"]
        ]
        if any(s.get("Effect") == "Allow" and as_list(s.get("Action")) != ["Update:*"] for s in statements(policy)):
            problems.append(f"{name}: has an Allow other than Update:*")
    return problems


# --------------------------------------------------------------------------
# Fixture table
# --------------------------------------------------------------------------

CASES: dict[str, tuple[Check, tuple[str, ...]]] = {
    "table_without_key": (check_key_everywhere, ("table CalculationsTable is not encrypted",)),
    "table_aws_owned_key": (check_key_everywhere, ("table IdempotencyTable is not encrypted",)),
    "table_third": (check_key_everywhere, ("expected two tables, found 3",)),
    "queue_without_key": (check_key_everywhere, ("queue OpsPublisherDlq is not encrypted",)),
    "topic_without_key": (check_key_everywhere, ("topic AlertsTopic is not encrypted",)),
    "log_group_without_key": (check_key_everywhere, ("log group CalculateLogGroup is not encrypted",)),
    "log_group_retention_literal": (check_key_everywhere, ("log group EventsLogGroup retention does not come",)),
    "log_group_added_without_key": (
        check_key_everywhere,
        ("expected eight log groups, found 9", "log group Extra is not encrypted"),
    ),
    "role_without_boundary": (check_roles, ("role CalculateRole has no permissions boundary",)),
    "role_boundary_literal": (check_roles, ("role WsHandlerRole has no permissions boundary",)),
    "role_managed_policy": (check_roles, ("role WsAuthorizerRole attaches managed policies",)),
    "role_trust_without_account": (check_roles, ("role OpsPublisherRole trust has no aws:SourceAccount",)),
    "role_trust_other_principal": (check_roles, ("role GraphQlLogsRole trusts something other than a service",)),
    "role_session_long": (check_roles, ("role EventsLogsRole session is not one hour",)),
    "role_added": (check_roles, ("roles are",)),
    "role_star_action": (
        check_role_permissions,
        ("CalculateRole: statement IdempotencyRecords has a wildcard action",),
    ),
    "role_star_resource": (
        check_role_permissions,
        ("WsAuthorizerRole: statement UseKeyThroughLogs has a wildcard resource",),
    ),
    "role_authorizer_reads_tables": (
        check_role_permissions,
        ("WsAuthorizerRole: actions differ by ['dynamodb:GetItem']",),
    ),
    "role_kms_without_via_service": (
        check_role_permissions,
        ("WsHandlerRole: statement UseKeyThroughTablesAndLogs has no kms:ViaService",),
    ),
    "role_kms_other_resource": (
        check_role_permissions,
        ("OpsPublisherRole: statement UseKeyThroughStreamQueueAndLogs does not name the key ARN",),
    ),
    "role_deny_statement": (
        check_role_permissions,
        ("GraphQlDataSourceRole: statement HistoryQuery is not a plain identity Allow",),
    ),
    "role_policy_without_logs": (check_role_permissions, ("EventsLogsRole: actions differ by",)),
    "queue_policy_allow": (check_queue_and_topic_policies, ("queue policy allows something",)),
    "queue_policy_without_tls_deny": (check_queue_and_topic_policies, ("queue policy does not deny non-TLS",)),
    "topic_policy_without_source_account": (
        check_queue_and_topic_policies,
        ("topic policy allow has no aws:SourceAccount",),
    ),
    "topic_policy_without_tls_deny": (check_queue_and_topic_policies, ("topic policy does not deny non-TLS",)),
    "topic_policy_second_allow": (
        check_queue_and_topic_policies,
        ("topic policy does not allow exactly sns:Publish for CloudWatch",),
    ),
    "support_email_used_twice": (check_support_email, ("root: SupportEmail is used 2 times, expected 1",)),
    "support_email_in_output": (check_support_email, ("ops: SupportEmail is used 2 times, expected 1",)),
    "support_email_in_api": (check_support_email, ("api: declares SupportEmail",)),
    "support_email_echoed": (check_support_email, ("ops: SupportEmail is not declared with NoEcho",)),
    "support_email_root_echoed": (check_support_email, ("root: SupportEmail is not declared with NoEcho",)),
    "subscription_http": (check_support_email, ("expected one subscription with the email protocol",)),
    "subscription_literal_endpoint": (check_support_email, ("the subscription endpoint is not SupportEmail",)),
    "environment_extra_variable": (check_lambda_environment, ("CalculateFunction: variables differ by ['EXTRA']",)),
    "environment_missing_variable": (
        check_lambda_environment,
        ("WsHandlerFunction: variables differ by ['EVENTS_HTTP_DOMAIN']",),
    ),
    "environment_value_changed": (check_lambda_environment, ("OpsPublisherFunction: POWERTOOLS_SERVICE_NAME is not",)),
    "environment_email_value": (check_lambda_environment, ("a variable holds an address, an ARN or an account id",)),
    "environment_account_value": (check_lambda_environment, ("a variable holds an address, an ARN or an account id",)),
    "environment_global": (check_lambda_environment, ("Globals.Function sets environment variables",)),
    "environment_function_added": (check_lambda_environment, ("functions are",)),
    "stage_log_format_forbidden": (
        check_websocket_stage,
        ("forbidden variable $context.identity.sourceIp", "access log keys differ"),
    ),
    "stage_log_format_user_agent_value": (
        check_websocket_stage,
        ("access log field status is", "forbidden variable $context.identity.userAgent"),
    ),
    "stage_log_format_missing_key": (check_websocket_stage, ("access log keys differ by ['subPrefix']",)),
    "stage_log_format_principal": (check_websocket_stage, ("forbidden variable $context.authorizer.principalId",)),
    "stage_log_format_not_json": (check_websocket_stage, ("the access log format is not JSON",)),
    "stage_logging_info": (check_websocket_stage, ("default route: LoggingLevel is not ERROR",)),
    "stage_data_trace": (check_websocket_stage, ("$connect: DataTraceEnabled is not false",)),
    "stage_connect_throttle_literal": (check_websocket_stage, ("$connect: throttles do not come from",)),
    "stage_without_auto_deploy": (check_websocket_stage, ("stage is not an auto-deployed stage",)),
    "stage_access_log_elsewhere": (check_websocket_stage, ("access logs do not go to WebSocketAccessLogGroup",)),
    "stage_execution_group_name": (check_websocket_stage, ("the execution log group is not",)),
    "stage_without_group_dependency": (check_websocket_stage, ("does not depend on the execution log group",)),
    "alarm_errors_removed": (check_alarms, ("Errors alarms cover",)),
    "alarm_errors_twice_on_one_function": (check_alarms, ("Errors alarms cover",)),
    "alarm_other_topic": (check_alarms, ("CalculateErrorsAlarm: does not notify the alerts topic",)),
    "alarm_errors_threshold": (check_alarms, ("WsHandlerErrorsAlarm: is not 'Errors above zero'",)),
    "alarm_throttles_function_removed": (check_alarms, ("does not read Throttles of the four functions",)),
    "alarm_throttles_expression": (check_alarms, ("does not add the four metrics above zero",)),
    "alarm_throttles_removed": (check_alarms, ("expected one metric-math alarm, found 0",)),
    "alarm_dlq_threshold": (check_alarms, ("the DLQ alarm is not",)),
    "alarm_dlq_topic": (check_alarms, ("the DLQ alarm does not notify the alerts topic",)),
    "alarm_extra_unknown": (check_alarms, ("Extra: is neither an Errors alarm nor the Throttles alarm",)),
    "tables_provisioned": (check_tables, ("CalculationsTable: billing mode is not on demand",)),
    "tables_protection_literal": (check_tables, ("IdempotencyTable: deletion protection does not come from",)),
    "tables_stream_keys_only": (check_tables, ("the stream is not NEW_IMAGE",)),
    "tables_pitr_literal": (check_tables, ("point-in-time recovery does not come from",)),
    "tables_insights_literal": (check_tables, ("Contributor Insights does not come from",)),
    "tables_calculations_ttl": (check_tables, ("CalculationsTable: has a time to live",)),
    "tables_idempotency_without_ttl": (check_tables, ("the 24-hour record expiry is not enabled",)),
    "tables_idempotency_pitr": (check_tables, ("IdempotencyTable: has point-in-time recovery",)),
    "tables_idempotency_insights": (check_tables, ("IdempotencyTable: has Contributor Insights",)),
    "skip_unknown_id": (check_checkov_skips, ("skips CKV_AWS_999, which is not a recorded deviation",)),
    "skip_without_comment": (check_checkov_skips, ("skip CKV_AWS_28 has no comment",)),
    "skip_without_row_id": (check_checkov_skips, ("skip CKV_AWS_28 comment lacks its deviation row id",)),
    "skip_on_wrong_resource": (check_checkov_skips, ("skips CKV_AWS_28 on a AWS::SQS::Queue",)),
    "rule_support_email_deleted": (check_rules_refuse_bad_cases, ("rule SupportEmailPresent does not refuse",)),
    "rule_query_token_deleted": (check_rules_refuse_bad_cases, ("rule ProdNoQueryToken does not refuse",)),
    "rule_query_token_condition_dev": (
        check_rules_refuse_bad_cases,
        ("prod: rule ProdNoQueryToken does not refuse: query token accepted",),
    ),
    "rule_custom_domain_condition_weak": (
        check_rules_refuse_bad_cases,
        ("rule NonDevNoCustomDomain does not refuse: custom domain on",),
    ),
    "rule_non_dev_certificate_removed": (
        check_rules_refuse_bad_cases,
        ("rule NonDevNoCustomDomain does not refuse: certificate set",),
    ),
    "rule_non_dev_domain_removed": (
        check_rules_refuse_bad_cases,
        ("rule NonDevNoCustomDomain does not refuse: domain set",),
    ),
    "rule_needs_both_certificate_removed": (
        check_rules_refuse_bad_cases,
        ("rule CustomDomainNeedsBoth does not refuse: domain on without certificate",),
    ),
    "rule_needs_both_host_removed": (
        check_rules_refuse_bad_cases,
        ("rule CustomDomainNeedsBoth does not refuse: domain on without host name",),
    ),
    "rule_prod_protection_removed": (
        check_rules_refuse_bad_cases,
        ("rule ProdInvariants does not refuse: no deletion protection",),
    ),
    "rule_prod_pitr_removed": (
        check_rules_refuse_bad_cases,
        ("rule ProdInvariants does not refuse: no point-in-time recovery",),
    ),
    "rule_prod_insights_removed": (
        check_rules_refuse_bad_cases,
        ("rule ProdInvariants does not refuse: no Contributor Insights",),
    ),
    "rule_prod_xray_removed": (check_rules_refuse_bad_cases, ("rule ProdInvariants does not refuse: no X-Ray",)),
    "rule_prod_window_wrong": (
        check_rules_refuse_bad_cases,
        ("rule ProdInvariants does not refuse: 7-day key window",),
    ),
    "rule_prod_retention_list_has_14": (
        check_rules_refuse_bad_cases,
        ("rule ProdInvariants does not refuse: 14-day retention",),
    ),
    "rule_prod_retention_list_has_30_and_60": (
        check_rules_refuse_bad_cases,
        ("does not refuse: 30-day retention", "does not refuse: 60-day retention"),
    ),
    "rule_dev_invariants_deleted": (check_rules_refuse_bad_cases, ("rule DevInvariants does not refuse",)),
    "rule_prod_refuses_everything": (check_rules_refuse_bad_cases, ("the rules refuse a good case",)),
    "rules_condition_changed": (check_rule_names, ("rule ProdInvariants: RuleCondition is not",)),
    "rules_extra": (check_rule_names, ("unexpected rule Surplus",)),
    "rules_missing": (check_rule_names, ("rule CustomDomainNeedsBoth is missing",)),
    "params_prod_pitr_off": (
        check_parameter_files_pass_rules,
        ("prod: rule ProdInvariants: Prod requires TablePointInTimeRecovery true",),
    ),
    "params_prod_query_token": (check_parameter_files_pass_rules, ("prod: rule ProdNoQueryToken",)),
    "params_prod_custom_domain": (check_parameter_files_pass_rules, ("prod: rule NonDevNoCustomDomain",)),
    "params_prod_short_retention": (
        check_parameter_files_pass_rules,
        ("prod: rule ProdInvariants: Prod requires LogRetentionDays",),
    ),
    "params_prod_window_short": (
        check_parameter_files_pass_rules,
        ("prod: rule ProdInvariants: Prod requires KmsDeletionWindowDays 30",),
    ),
    "params_prod_protection_off": (
        check_parameter_files_pass_rules,
        ("prod: rule ProdInvariants: Prod requires TableDeletionProtection true",),
    ),
    "params_prod_insights_off": (
        check_parameter_files_pass_rules,
        ("prod: rule ProdInvariants: Prod requires TableContributorInsights true",),
    ),
    "params_prod_xray_off": (
        check_parameter_files_pass_rules,
        ("prod: rule ProdInvariants: Prod requires EnableXRay true",),
    ),
    "params_dev_protection_on": (check_parameter_files_pass_rules, ("dev: rule DevInvariants",)),
    "params_dev_custom_domain_without_certificate": (
        check_parameter_files_pass_rules,
        ("dev: rule CustomDomainNeedsBoth",),
    ),
    "policy_data_without_idempotency": (
        check_stack_policies,
        ("data: replace and delete of IdempotencyTable are not denied",),
    ),
    "policy_security_without_alias": (
        check_stack_policies,
        ("security: replace and delete of MainKmsKeyAlias are not denied",),
    ),
    "policy_root_deny_replace_only": (check_stack_policies, ("root: replace and delete of DataStack are not denied",)),
    "policy_unknown_logical_id": (
        check_stack_policies,
        ("data: denies Ghost, which is not protected here", "data: denies CalculationsTables"),
    ),
    "policy_resource_missing_from_template": (
        check_stack_policies,
        ("data: IdempotencyTable is not a resource of the template",),
    ),
    "policy_without_allow_update": (check_stack_policies, ("security: no statement allows Update:* on *",)),
    "policy_second_allow": (check_stack_policies, ("root: has an Allow other than Update:*",)),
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


@pytest.mark.parametrize("template_name", ["root", "api"])
@pytest.mark.parametrize(
    ("host", "accepted"),
    [
        ("ws.example.invalid", False),
        ("wsss.example.invalid", False),
        ("wss.example.invalid", True),
        ("", True),
    ],
)
def test_ws_domain_name_pattern(tree: Tree, template_name: str, host: str, accepted: bool) -> None:
    """Both templates accept only an empty value or a host that starts with the label wss."""
    template = tree.root if template_name == "root" else tree.nested[template_name]
    assert (parameter_problem(template, "WsDomainName", host) is None) is accepted
