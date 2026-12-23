"""Leftover check: tag search, name patterns of design 7.2 (untagged leftovers fail), pending key labelled, no ids."""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any

import pytest
from botocore.exceptions import ClientError

import post_destroy_check
from iac_common import load_registry
from post_destroy_check import CheckClients

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/example-deploy"
CERT_ARN = f"arn:aws:acm:us-east-2:{ACCOUNT}:certificate/00000000-0000-0000-0000-000000000000"
HOST = "wss.example.invalid"
KEY_ARN = f"arn:aws:kms:us-east-2:{ACCOUNT}:key/00000000-0000-0000-0000-0000000000aa"
TABLE_ARN = f"arn:aws:dynamodb:us-east-2:{ACCOUNT}:table/example-table"
STREAM_ARN = f"{TABLE_ARN}/stream/2026-01-01T00:00:00.000"
REGISTRY = load_registry()
NAMES = REGISTRY["mustNotExist"]["dev"]
ENVIRON = {"ROLE_ARN": ROLE_ARN, "AWS_ACCOUNT_ID": ACCOUNT, "IAC_TOOL": "other"}


def not_found(code: str = "ResourceNotFoundException") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": ACCOUNT}}, "Op")


@dataclass
class World:
    """What still exists in the account; every client method is answered from it."""

    tagged: list[str] = field(default_factory=list)
    key_state: str = "PendingDeletion"
    stream_status: str = "DISABLED"  # "" means the stream is not found
    stacks: set[str] = field(default_factory=set)
    functions: set[str] = field(default_factory=set)
    layers: set[str] = field(default_factory=set)
    roles: set[str] = field(default_factory=set)
    log_groups: list[str] = field(default_factory=list)
    tables: set[str] = field(default_factory=set)
    queues: set[str] = field(default_factory=set)
    topics: list[str] = field(default_factory=list)
    alarms: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    graphql: list[str] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    sockets: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    parameters: set[str] = field(default_factory=set)
    pools: list[str] = field(default_factory=list)
    account: str = ACCOUNT
    tag_pages: bool = False
    fail_on: str = ""
    calls: list[str] = field(default_factory=list)

    def _maybe_fail(self, name: str) -> None:
        self.calls.append(name)
        if name == self.fail_on:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": ACCOUNT}}, name)

    def get_caller_identity(self) -> dict[str, str]:
        return {"Account": self.account}

    def get_resources(self, TagFilters: list[dict[str, Any]], PaginationToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("get_resources")
        assert TagFilters == [{"Key": "repo-name", "Values": [REGISTRY["repository"]]}]
        if self.tag_pages and PaginationToken is None:
            return {"ResourceTagMappingList": [{"ResourceARN": self.tagged[0]}], "PaginationToken": "p"}
        return {"ResourceTagMappingList": [{"ResourceARN": arn} for arn in self.tagged[1 if self.tag_pages else 0 :]]}

    def describe_key(self, KeyId: str) -> dict[str, Any]:
        self._maybe_fail("describe_key")
        return {"KeyMetadata": {"KeyState": self.key_state}}

    def describe_stacks(self, StackName: str) -> dict[str, Any]:
        self._maybe_fail("describe_stacks")
        if StackName not in self.stacks:
            raise ClientError({"Error": {"Code": "ValidationError", "Message": "Stack does not exist"}}, "Op")
        return {"Stacks": [{}]}

    def get_function_configuration(self, FunctionName: str) -> dict[str, Any]:
        self._maybe_fail("get_function_configuration")
        if FunctionName not in self.functions:
            raise not_found()
        return {}

    def list_layer_versions(self, LayerName: str, Marker: str | None = None) -> dict[str, Any]:
        self._maybe_fail("list_layer_versions")
        return {"LayerVersions": [{"Version": 1}] if LayerName in self.layers else []}

    def get_role(self, RoleName: str) -> dict[str, Any]:
        self._maybe_fail("get_role")
        if RoleName not in self.roles:
            raise not_found("NoSuchEntity")
        return {}

    def describe_log_groups(self, logGroupNamePrefix: str, nextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("describe_log_groups")
        return {"logGroups": [{"logGroupName": n} for n in self.log_groups if n.startswith(logGroupNamePrefix)]}

    def describe_table(self, TableName: str) -> dict[str, Any]:
        self._maybe_fail("describe_table")
        if TableName not in self.tables:
            raise not_found()
        return {}

    def describe_stream(self, StreamArn: str) -> dict[str, Any]:
        self._maybe_fail("describe_stream")
        assert StreamArn == STREAM_ARN
        if not self.stream_status:
            raise not_found()
        return {"StreamDescription": {"StreamStatus": self.stream_status}}

    def get_queue_url(self, QueueName: str) -> dict[str, Any]:
        self._maybe_fail("get_queue_url")
        if QueueName not in self.queues:
            raise not_found("AWS.SimpleQueueService.NonExistentQueue")
        return {}

    def list_topics(self, NextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("list_topics")
        return {"Topics": [{"TopicArn": f"arn:aws:sns:us-east-2:{ACCOUNT}:{n}"} for n in self.topics]}

    def describe_alarms(self, AlarmNamePrefix: str, NextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("describe_alarms")
        return {"MetricAlarms": [{"AlarmName": n} for n in self.alarms if n.startswith(AlarmNamePrefix)]}

    def list_aliases(self, Marker: str | None = None) -> dict[str, Any]:
        self._maybe_fail("list_aliases")
        return {"Aliases": [{"AliasName": n} for n in self.aliases]}

    def list_graphql_apis(self, nextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("list_graphql_apis")
        return {"graphqlApis": [{"name": n} for n in self.graphql]}

    def list_apis(self, nextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("list_apis")
        return {"apis": [{"name": n} for n in self.events]}

    def get_apis(self, NextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("get_apis")
        return {"Items": [{"Name": n} for n in self.sockets]}

    def get_domain_names(self, NextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("get_domain_names")
        return {"Items": [{"DomainName": n} for n in self.domains]}

    def get_parameter(self, Name: str) -> dict[str, Any]:
        self._maybe_fail("get_parameter")
        if Name == "/oecalc/dev/ws-certificate-arn":
            return {"Parameter": {"Value": CERT_ARN}}
        if Name not in self.parameters:
            raise not_found("ParameterNotFound")
        return {"Parameter": {"Value": "x"}}

    def describe_certificate(self, CertificateArn: str) -> dict[str, Any]:
        self._maybe_fail("describe_certificate")
        return {"Certificate": {"Status": "ISSUED", "DomainName": HOST}}

    def list_user_pools(self, MaxResults: int, NextToken: str | None = None) -> dict[str, Any]:
        self._maybe_fail("list_user_pools")
        return {"UserPools": [{"Name": n} for n in self.pools]}

    def clients(self) -> CheckClients:
        return CheckClients(
            sts=self,
            tagging=self,
            cloudformation=self,
            lambda_=self,
            iam=self,
            logs=self,
            dynamodb=self,
            dynamodbstreams=self,
            sqs=self,
            sns=self,
            cloudwatch=self,
            kms=self,
            appsync=self,
            apigatewayv2=self,
            ssm=self,
            acm=self,
            cognito=self,
        )


def run(world: World, environ: dict[str, str] | None = None) -> tuple[int, str]:
    out = io.StringIO()
    code = post_destroy_check.main([], environ=environ or ENVIRON, clients=world.clients(), out=out)
    return code, out.getvalue()


def printed(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.startswith("::add-mask::"))


def test_clean_account_passes() -> None:
    code, text = run(World())
    assert code == 0
    assert "leftover check passed" in text


def test_key_pending_deletion_is_labelled_not_counted() -> None:
    code, text = run(World(tagged=[KEY_ARN]))
    assert code == 0
    assert "label: kms:key: pending deletion (not counted)" in text


def test_key_not_pending_deletion_is_a_leftover() -> None:
    code, text = run(World(tagged=[KEY_ARN], key_state="Enabled"))
    assert code == 1
    assert "leftover: tagged kms:key" in text


def test_tagged_resource_fails_with_service_and_type_only() -> None:
    code, text = run(World(tagged=[TABLE_ARN]))
    assert code == 1
    assert "leftover: tagged dynamodb:table" in text
    assert "example-table" not in printed(text)


@pytest.mark.parametrize("status", ["DISABLED", ""])
def test_stream_of_a_deleted_table_is_labelled_not_counted(status: str) -> None:
    code, text = run(World(tagged=[STREAM_ARN], stream_status=status))
    assert code == 0
    assert "label: dynamodb:stream: of a deleted table (not counted)" in text


@pytest.mark.parametrize(
    ("tables", "status"), [({"example-table"}, "DISABLED"), (set(), "ENABLED"), (set(), "DISABLING")]
)
def test_stream_still_in_use_is_a_leftover(tables: set[str], status: str) -> None:
    code, text = run(World(tagged=[STREAM_ARN], tables=tables, stream_status=status))
    assert code == 1
    assert "leftover: tagged dynamodb:stream" in text


@pytest.mark.parametrize("suffix", ["index/i", "backup/b"])
def test_other_children_of_a_missing_table_are_leftovers(suffix: str) -> None:
    code, _ = run(World(tagged=[f"{TABLE_ARN}/{suffix}"]))
    assert code == 1


@pytest.mark.parametrize(
    ("operation", "check"), [("describe_table", "table lookup"), ("describe_stream", "stream lookup")]
)
def test_a_denied_stream_check_fails_closed(operation: str, check: str) -> None:
    code, text = run(World(tagged=[STREAM_ARN], fail_on=operation))
    assert code == 1
    assert f"{check} failed (AccessDenied)" in text


def test_tag_search_follows_pagination() -> None:
    code, text = run(World(tagged=[TABLE_ARN, TABLE_ARN], tag_pages=True))
    assert code == 1
    assert text.count("leftover: tagged dynamodb:table") == 2


def test_untagged_leftover_matching_a_name_pattern_fails() -> None:
    world = World(tables={NAMES["tables"][0]})
    code, text = run(world)
    assert code == 1
    assert f"leftover: table: {NAMES['tables'][0]}" in text


@pytest.mark.parametrize(
    ("kind", "attribute", "value"),
    [
        ("stack", "stacks", {NAMES["stacks"][0]}),
        ("function", "functions", {NAMES["functions"][0]}),
        ("layer", "layers", {NAMES["layers"][0]}),
        ("role", "roles", {NAMES["roles"][0]}),
        ("queue", "queues", {NAMES["queues"][0]}),
        ("parameter", "parameters", {NAMES["ssmParameters"][0]}),
        ("log group", "log_groups", ["/aws/lambda/fnc-useast2-oecalc-ws-calculate-dev"]),
        ("log group", "log_groups", [NAMES["logGroups"][1]]),
        ("topic", "topics", [NAMES["topics"][0]]),
        ("alarm", "alarms", [NAMES["alarms"][0]]),
        ("key alias", "aliases", [NAMES["kmsAliases"][0]]),
        ("GraphQL API", "graphql", [NAMES["apis"]["graphql"]]),
        ("Events API", "events", [NAMES["apis"]["events"]]),
        ("WebSocket API", "sockets", [NAMES["apis"]["webSocket"]]),
        ("legacy user pool", "pools", [NAMES["legacyMarkers"]["userPools"][0]]),
    ],
)
def test_each_name_pattern_is_searched(kind: str, attribute: str, value: Any) -> None:
    world = World()
    setattr(world, attribute, value)
    code, text = run(world)
    assert code == 1
    assert f"leftover: {kind}: " in text


def test_names_that_only_look_alike_do_not_fail() -> None:
    world = World(
        log_groups=["/aws/lambda/fnc-useast2-oecalc-ws-calculate-prod"],
        alarms=["alrm-useast2-oecalc-ws-errors-prod", "alrm-useast2-oecalc-ws-cert-expiry-30d-dev"],
        topics=["sns-useast2-oecalc-ws-alerts-prod"],
        graphql=["gql-useast2-oecalc-ws-prod"],
    )
    assert run(world)[0] == 0


def test_custom_domain_leftover_fails_without_printing_the_host() -> None:
    code, text = run(World(domains=[HOST]))
    assert code == 1
    assert "leftover: custom domain: still set" in text
    assert HOST not in printed(text)


def test_leftover_output_never_holds_ids() -> None:
    world = World(tagged=[TABLE_ARN], tables={NAMES["tables"][0]}, domains=[HOST])
    _, text = run(world)
    assert ACCOUNT not in printed(text)
    assert "arn:" not in printed(text)


def test_an_aws_error_fails_the_check_instead_of_passing() -> None:
    code, text = run(World(fail_on="describe_table"))
    assert code == 1
    assert "table lookup failed (AccessDenied)" in text


def test_tag_search_error_fails() -> None:
    code, text = run(World(fail_on="get_resources"))
    assert code == 1
    assert "tag search failed" in text


def test_account_mismatch_stops_before_searching() -> None:
    world = World(account="999999999999")
    code, _ = run(world)
    assert code == 1
    assert "get_resources" not in world.calls


def test_iac_tool_is_not_read() -> None:
    assert run(World(), {**ENVIRON, "IAC_TOOL": "terraform"})[0] == 0


def test_pagination_that_never_ends_is_bounded() -> None:
    class Endless(World):
        def list_aliases(self, Marker: str | None = None) -> dict[str, Any]:
            return {"Aliases": [], "NextMarker": "again"}

    code, text = run(Endless())
    assert code == 1
    assert "did not end" in text
