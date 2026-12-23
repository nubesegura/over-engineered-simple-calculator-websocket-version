"""Leftover check after Destroy DEV: fails with the list of what still exists.

Two searches, so that an untagged resource cannot escape: (1) every resource carrying the ``repo-name`` tag of this
repository; (2) the names of ``mustNotExist.dev`` in ``stacks.json`` (design 7.2). A KMS key that is
``PendingDeletion`` is labelled and not counted (the dev window keeps it for 7 days), and so is the disabled or
missing stream of a deleted table (DynamoDB keeps it in the tag index up to 24 hours). Output names the kind of each
leftover (the static name from the registry, or ``service:type`` for a tag hit), never an ARN or an account id.
``IAC_TOOL`` is not read. ``--retries`` repeats the search while something is left, because a delete can reach the tag
index late. Usage: ``python aws/scripts/post_destroy_check.py [--retries N] [--wait SECONDS]``.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any, TextIO

from botocore.exceptions import BotoCoreError, ClientError

from cfn_destroy import check_destroy_identity
from front_checks import Clients, resolve_certificate
from iac_common import PageLimitError, ScriptError, aws_client, aws_error_code, load_registry, paginate
from mask import Masker

ENVIRONMENT = "dev"
TAG_KEY = "repo-name"
MAX_PAGES = 100
NOT_FOUND_CODES = frozenset(
    {
        "ResourceNotFoundException",
        "NoSuchEntity",
        "NotFoundException",
        "ParameterNotFound",
        "QueueDoesNotExist",
        "AWS.SimpleQueueService.NonExistentQueue",
    }
)
PENDING_DELETION = "PendingDeletion"


class LeftoverCheckError(ScriptError):
    """The check could not run (an AWS call failed); never a pass."""


@dataclass(frozen=True)
class CheckClients:
    """The AWS clients of the check (replaced by fakes in tests)."""

    sts: Any
    tagging: Any
    cloudformation: Any
    lambda_: Any
    iam: Any
    logs: Any
    dynamodb: Any
    dynamodbstreams: Any
    sqs: Any
    sns: Any
    cloudwatch: Any
    kms: Any
    appsync: Any
    apigatewayv2: Any
    ssm: Any
    acm: Any
    cognito: Any


@dataclass
class Findings:
    """Leftovers (counted) and labels (not counted)."""

    leftovers: list[str] = field(default_factory=list)
    labels: list[str] = field(default_factory=list)


def build_clients(region: str) -> CheckClients:
    """Real clients with bounded timeouts."""
    return CheckClients(
        sts=aws_client("sts", region),
        tagging=aws_client("resourcegroupstaggingapi", region),
        cloudformation=aws_client("cloudformation", region),
        lambda_=aws_client("lambda", region),
        iam=aws_client("iam", region),
        logs=aws_client("logs", region),
        dynamodb=aws_client("dynamodb", region),
        dynamodbstreams=aws_client("dynamodbstreams", region),
        sqs=aws_client("sqs", region),
        sns=aws_client("sns", region),
        cloudwatch=aws_client("cloudwatch", region),
        kms=aws_client("kms", region),
        appsync=aws_client("appsync", region),
        apigatewayv2=aws_client("apigatewayv2", region),
        ssm=aws_client("ssm", region),
        acm=aws_client("acm", region),
        cognito=aws_client("cognito-idp", region),
    )


def _is_missing(error: ClientError) -> bool:
    details = error.response.get("Error", {})
    if details.get("Code") in NOT_FOUND_CODES:
        return True
    return details.get("Code") == "ValidationError" and "does not exist" in details.get("Message", "")


def _exists(check: str, call: Callable[[], Any]) -> bool:
    """``True`` when the lookup succeeds, ``False`` when the resource is not found; other errors stop the check."""
    try:
        call()
    except ClientError as error:
        if _is_missing(error):
            return False
        raise LeftoverCheckError(f"{check} failed ({aws_error_code(error)})") from None
    except BotoCoreError as error:
        raise LeftoverCheckError(f"{check} failed ({aws_error_code(error)})") from None
    return True


def _pages(
    check: str, call: Callable[..., dict[str, Any]], items: str, *, request: str, response: str, **kwargs: Any
) -> Iterator[dict[str, Any]]:
    """Items of a paginated listing; ``request`` and ``response`` name the token fields."""
    try:
        yield from paginate(call, items, request=request, response=response, max_pages=MAX_PAGES, **kwargs)
    except PageLimitError:
        raise LeftoverCheckError(f"{check} did not end") from None
    except (ClientError, BotoCoreError) as error:
        raise LeftoverCheckError(f"{check} failed ({aws_error_code(error)})") from None


def _arn_kind(arn: str) -> str:
    parts = arn.split(":", 5)
    service = parts[2] if len(parts) > 2 else "unknown"
    resource = parts[5] if len(parts) > 5 else ""
    kind = resource.replace(":", "/").split("/")[0] if resource else "resource"
    return f"{service}:{kind}"


def check_tagged(clients: CheckClients, repository: str, findings: Findings, masker: Masker) -> None:
    """Every tagged resource; a key pending deletion and a stream of a deleted table are labelled, not counted."""
    arns = [
        str(item["ResourceARN"])
        for item in _pages(
            "tag search",
            clients.tagging.get_resources,
            "ResourceTagMappingList",
            request="PaginationToken",
            response="PaginationToken",
            TagFilters=[{"Key": TAG_KEY, "Values": [repository]}],
        )
    ]
    for arn in arns:
        masker.mask(arn)
        if _arn_kind(arn) == "kms:key" and _key_state(clients.kms, arn) == PENDING_DELETION:
            findings.labels.append("kms:key: pending deletion (not counted)")
            continue
        table = _stream_table(arn)
        if table and _is_dead_stream(clients, arn, table):
            findings.labels.append("dynamodb:stream: of a deleted table (not counted)")
        else:
            findings.leftovers.append(f"tagged {'dynamodb:stream' if table else _arn_kind(arn)}")


def _key_state(kms: Any, arn: str) -> str:
    try:
        return str(kms.describe_key(KeyId=arn)["KeyMetadata"]["KeyState"])
    except (ClientError, BotoCoreError) as error:
        raise LeftoverCheckError(f"key lookup failed ({aws_error_code(error)})") from None


def _stream_table(arn: str) -> str:
    """The table name of a DynamoDB stream ARN (``table/<name>/stream/<label>``), empty for any other ARN."""
    if _arn_kind(arn) != "dynamodb:table":
        return ""
    parts = arn.split(":", 5)[5].split("/")
    return parts[1] if len(parts) > 3 and parts[2] == "stream" else ""


def _is_dead_stream(clients: CheckClients, arn: str, table: str) -> bool:
    """``True`` only when the table is gone and its stream is disabled or not found."""
    if _exists("table lookup", partial(clients.dynamodb.describe_table, TableName=table)):
        return False
    status: list[str] = []

    def describe() -> None:
        status.append(str(clients.dynamodbstreams.describe_stream(StreamArn=arn)["StreamDescription"]["StreamStatus"]))

    return not _exists("stream lookup", describe) or status == ["DISABLED"]


def _matching(names: Sequence[str], found: Sequence[str]) -> list[str]:
    return [name for name in names if any(fnmatch.fnmatchcase(candidate, name) for candidate in found)]


def _prefix(pattern: str) -> str:
    return pattern.split("*", 1)[0]


def check_names(clients: CheckClients, names: Mapping[str, Any], findings: Findings) -> None:
    """The name patterns of design 7.2 (``mustNotExist.dev``) that still resolve to something (static names)."""
    hits: list[tuple[str, str]] = []

    def exists(kind: str, name: str, check: str, call: Callable[[], Any]) -> None:
        if _exists(check, call):
            hits.append((kind, name))

    for name in names["stacks"]:
        exists("stack", name, "stack lookup", partial(clients.cloudformation.describe_stacks, StackName=name))
    for name in names["functions"]:
        exists(
            "function",
            name,
            "function lookup",
            partial(clients.lambda_.get_function_configuration, FunctionName=name),
        )
    for name in names["layers"]:
        versions = list(
            _pages(
                "layer lookup",
                clients.lambda_.list_layer_versions,
                "LayerVersions",
                request="Marker",
                response="NextMarker",
                LayerName=name,
            )
        )
        if versions:
            hits.append(("layer", name))
    for name in names["roles"]:
        exists("role", name, "role lookup", partial(clients.iam.get_role, RoleName=name))
    for pattern in names["logGroups"]:
        groups = [
            str(group["logGroupName"])
            for group in _pages(
                "log group lookup",
                clients.logs.describe_log_groups,
                "logGroups",
                request="nextToken",
                response="nextToken",
                logGroupNamePrefix=_prefix(pattern),
            )
        ]
        hits.extend(("log group", name) for name in _matching([pattern], groups))
    for name in names["tables"]:
        exists("table", name, "table lookup", partial(clients.dynamodb.describe_table, TableName=name))
    for name in names["queues"]:
        exists("queue", name, "queue lookup", partial(clients.sqs.get_queue_url, QueueName=name))
    topics = [
        str(topic["TopicArn"]).rsplit(":", 1)[-1]
        for topic in _pages(
            "topic lookup", clients.sns.list_topics, "Topics", request="NextToken", response="NextToken"
        )
    ]
    hits.extend(("topic", name) for name in _matching(names["topics"], topics))
    for pattern in names["alarms"]:
        alarms = [
            str(alarm["AlarmName"])
            for alarm in _pages(
                "alarm lookup",
                clients.cloudwatch.describe_alarms,
                "MetricAlarms",
                request="NextToken",
                response="NextToken",
                AlarmNamePrefix=_prefix(pattern),
            )
        ]
        hits.extend(("alarm", name) for name in _matching([pattern], alarms))
    aliases = [
        str(alias["AliasName"])
        for alias in _pages(
            "alias lookup", clients.kms.list_aliases, "Aliases", request="Marker", response="NextMarker"
        )
    ]
    hits.extend(("key alias", name) for name in _matching(names["kmsAliases"], aliases))
    hits.extend(_api_hits(clients, names["apis"]))
    for name in names["ssmParameters"]:
        exists("parameter", name, "parameter lookup", partial(clients.ssm.get_parameter, Name=name))
    pools = [
        str(pool["Name"])
        for pool in _pages(
            "user pool lookup",
            clients.cognito.list_user_pools,
            "UserPools",
            request="NextToken",
            response="NextToken",
            MaxResults=60,
        )
    ]
    hits.extend(("legacy user pool", name) for name in _matching(names["legacyMarkers"]["userPools"], pools))
    findings.leftovers.extend(f"{kind}: {name}" for kind, name in hits)


def _api_hits(clients: CheckClients, apis: Mapping[str, str]) -> list[tuple[str, str]]:
    graphql = [
        str(api["name"])
        for api in _pages(
            "GraphQL API lookup",
            clients.appsync.list_graphql_apis,
            "graphqlApis",
            request="nextToken",
            response="nextToken",
        )
    ]
    events = [
        str(api["name"])
        for api in _pages(
            "Events API lookup", clients.appsync.list_apis, "apis", request="nextToken", response="nextToken"
        )
    ]
    sockets = [
        str(api["Name"])
        for api in _pages(
            "WebSocket API lookup", clients.apigatewayv2.get_apis, "Items", request="NextToken", response="NextToken"
        )
    ]
    found = (
        ("GraphQL API", apis["graphql"], graphql),
        ("Events API", apis["events"], events),
        ("WebSocket API", apis["webSocket"], sockets),
    )
    return [(kind, name) for kind, name, candidates in found if name in candidates]


def check_custom_domain(clients: CheckClients, registry: Mapping[str, Any], findings: Findings, masker: Masker) -> None:
    """The dev custom domain (the certificate host) must be gone; the host is never printed."""
    lookup = Clients(sts=clients.sts, ssm=clients.ssm, acm=clients.acm, apigateway=None)
    _, host = resolve_certificate(lookup, registry["wsCertificateParameter"][ENVIRONMENT], masker)
    domains = [
        str(domain["DomainName"])
        for domain in _pages(
            "custom domain lookup",
            clients.apigatewayv2.get_domain_names,
            "Items",
            request="NextToken",
            response="NextToken",
        )
    ]
    if host in domains:
        findings.leftovers.append("custom domain: still set")


def run_check(clients: CheckClients, registry: Mapping[str, Any], masker: Masker) -> Findings:
    """Both searches; the caller decides the exit code from ``leftovers``."""
    findings = Findings()
    check_tagged(clients, registry["repository"], findings, masker)
    check_names(clients, registry["mustNotExist"][ENVIRONMENT], findings)
    check_custom_domain(clients, registry, findings, masker)
    return findings


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    clients: CheckClients | None = None,
    out: TextIO | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Entry point. Returns 0 when nothing is left, 1 with the list otherwise."""
    parser = argparse.ArgumentParser(description="Leftover check after Destroy DEV")
    parser.add_argument("--retries", type=int, default=0)
    parser.add_argument("--wait", type=float, default=60.0)
    args = parser.parse_args(list(argv or []))
    environ = os.environ if environ is None else environ
    stream = sys.stdout if out is None else out
    masker = Masker(out=stream, environ=environ)
    registry = load_registry()
    try:
        run_clients = clients or build_clients(registry["environments"][ENVIRONMENT]["region"])
        check_destroy_identity(environ, run_clients.sts, masker)
        findings = run_check(run_clients, registry, masker)
        for _ in range(args.retries):
            if not findings.leftovers:
                break
            sleep(args.wait)
            findings = run_check(run_clients, registry, masker)
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    for label in findings.labels:
        stream.write(f"label: {label}\n")
    if findings.leftovers:
        for leftover in findings.leftovers:
            stream.write(f"leftover: {masker.sanitize(leftover)}\n")
        masker.annotate("error", f"leftover check failed: {len(findings.leftovers)} leftover(s)")
        return 1
    stream.write("leftover check passed\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
