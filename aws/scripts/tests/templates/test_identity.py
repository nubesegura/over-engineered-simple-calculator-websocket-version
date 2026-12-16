"""Identity tests: the two accepted app clients, one anchored expression, the entry points.

The GraphQL API and the Events API share one expression built by the root; the
WebSocket authorizer holds the exact set of the two ids. The checks evaluate the
expression offline (the Join is resolved with placeholder ids and matched as
Python regular expressions) and the root Rules with the evaluator of the
conftest. Each check is exercised on the real tree and on a planted defect
(``fixtures/templates/identity``). Offline only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from conftest import (
    PUBLIC_CLIENT,
    WEB_CLIENT,
    Check,
    Tree,
    as_list,
    evaluate,
    fixture_names,
    is_ref,
    parameter_problem,
    props,
    refused_by_rule,
    run_planted,
)

MODULE = "identity"
THIRD_CLIENT = "examplethirdclient00003"
CLIENT_PATTERN = "^[a-z0-9]{20,128}$"
CANONICAL_REGEX = {
    "Fn::Join": ["", ["^(", {"Ref": "CognitoAppClientId"}, "|", {"Ref": "CognitoPublicAppClientId"}, ")$"]]
}
IDS = {"CognitoAppClientId": WEB_CLIENT, "CognitoPublicAppClientId": PUBLIC_CLIENT}
# Parameter values CloudFormation must refuse for a client id: wildcard, empty, injection, case, length.
BAD_CLIENT_IDS = (
    ".*",
    "",
    "a|b",
    f"{WEB_CLIENT}|.*",
    WEB_CLIENT.upper(),
    "a" * 19,
    "a" * 129,
    f"{WEB_CLIENT}\n",
    f"{WEB_CLIENT} ",
)


def n2_strings() -> list[str]:
    """Each allowed id with a suffix, with a prefix, and cut to a substring: six strings."""
    return [value for client in (WEB_CLIENT, PUBLIC_CLIENT) for value in (client + "x", "x" + client, client[1:-1])]


def n3_strings() -> list[str]:
    """Forms of an allowed id that must also be refused: the third client, the joined literal, spacing, case."""
    return [
        THIRD_CLIENT,
        f"{WEB_CLIENT}|{PUBLIC_CLIENT}",
        WEB_CLIENT + "\n",
        WEB_CLIENT + " ",
        PUBLIC_CLIENT.upper(),
        "",
    ]


def _stack_parameters(tree: Tree, stack: str) -> dict[str, Any]:
    return props(tree.root["Resources"][stack]).get("Parameters") or {}


def _resource(tree: Tree, template: str, logical_id: str) -> dict[str, Any]:
    return tree.nested[template]["Resources"].get(logical_id) or {}


def _entry_point_expressions(tree: Tree) -> dict[str, Any]:
    return {stack: _stack_parameters(tree, stack).get("AllowedClientIdRegex") for stack in ("OpsStack", "ApiStack")}


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def check_one_expression(tree: Tree) -> list[str]:
    """The root builds the expression once: both Join values are identical and have the canonical shape."""
    problems: list[str] = []
    expressions = _entry_point_expressions(tree)
    if expressions["OpsStack"] != expressions["ApiStack"]:
        problems.append("the OpsStack and ApiStack AllowedClientIdRegex expressions differ")
    for stack, expression in expressions.items():
        if expression != CANONICAL_REGEX:
            problems.append(
                f"{stack}: AllowedClientIdRegex is not ^(<web>|<public>)$ built from the two client parameters"
            )
    return problems


def check_expression_refuses_lookalikes(tree: Tree) -> list[str]:
    """Evaluated with the two sample ids, each entry point accepts exactly them and refuses the lookalikes."""
    problems: list[str] = []
    for stack, expression in _entry_point_expressions(tree).items():
        try:
            pattern = str(evaluate(expression, IDS))
            compiled = re.compile(pattern)
        except ValueError, KeyError, re.error, TypeError:
            problems.append(f"{stack}: the expression cannot be evaluated")
            continue
        for allowed in (WEB_CLIENT, PUBLIC_CLIENT):
            if compiled.fullmatch(allowed) is None:
                problems.append(f"{stack}: refuses the allowed id {allowed}")
        problems += [f"{stack}: accepts {value!r} (search)" for value in n2_strings() if compiled.search(value)]
        problems += [
            f"{stack}: accepts {value!r}" for value in n2_strings() + n3_strings() if compiled.fullmatch(value)
        ]
    return problems


def check_client_id_parameters(tree: Tree) -> list[str]:
    """Root client ids and the derived expression are constrained by patterns that refuse wildcards and empties."""
    problems: list[str] = []
    for name in ("CognitoAppClientId", "CognitoPublicAppClientId"):
        spec = tree.root["Parameters"].get(name) or {}
        if spec.get("AllowedPattern") != CLIENT_PATTERN:
            problems.append(f"{name}: AllowedPattern is not {CLIENT_PATTERN}")
        problems += [
            f"{name}: accepts {value!r}"
            for value in BAD_CLIENT_IDS
            if parameter_problem(tree.root, name, value) is None
        ]
        if parameter_problem(tree.root, name, WEB_CLIENT) is not None:
            problems.append(f"{name}: refuses a valid id")
    valid = f"^({WEB_CLIENT}|{PUBLIC_CLIENT})$"
    bad_expressions = (
        "^(.*|.*)$",
        ".*",
        f"^({WEB_CLIENT})$",
        f"({WEB_CLIENT}|{PUBLIC_CLIENT})",
        f"^({WEB_CLIENT}|.*)$",
        "",
    )
    for template in ("ops", "api"):
        document = tree.nested[template]
        if parameter_problem(document, "AllowedClientIdRegex", valid) is not None:
            problems.append(f"{template}: AllowedClientIdRegex refuses the expected expression")
        problems += [
            f"{template}: AllowedClientIdRegex accepts {value!r}"
            for value in bad_expressions
            if parameter_problem(document, "AllowedClientIdRegex", value) is None
        ]
    return problems


def check_authorizer_client_set(tree: Tree) -> list[str]:
    """The authorizer gets exactly the two ids, comma separated, and checks membership (no expression)."""
    function = props(_resource(tree, "api", "WsAuthorizerFunction"))
    variables = (function.get("Environment") or {}).get("Variables") or {}
    expected = {"Fn::Join": [",", [{"Ref": "CognitoAppClientId"}, {"Ref": "CognitoPublicAppClientId"}]]}
    if variables.get("ALLOWED_CLIENT_IDS") != expected:
        return ["ALLOWED_CLIENT_IDS is not the two client parameters joined by a comma"]
    allowed = set(str(evaluate(expected, IDS)).split(","))
    problems = []
    if allowed != {WEB_CLIENT, PUBLIC_CLIENT}:
        problems.append("the allowed set is not exactly the two ids")
    problems += [f"membership accepts {value!r}" for value in n2_strings() + n3_strings() if value in allowed]
    if not is_ref(variables.get("USER_POOL_ID"), "CognitoUserPoolId"):
        problems.append("USER_POOL_ID is not the pool parameter")
    for stack_parameter in ("CognitoAppClientId", "CognitoPublicAppClientId"):
        if not is_ref(_stack_parameters(tree, "ApiStack").get(stack_parameter), stack_parameter):
            problems.append(f"the root does not pass {stack_parameter} unchanged to ApiStack")
    return problems


def check_entry_points(tree: Tree) -> list[str]:
    """GraphQL and Events use the shared expression with Cognito; Events publishing is IAM only."""
    problems: list[str] = []
    graphql = props(_resource(tree, "api", "GraphQlApi"))
    pool = graphql.get("UserPoolConfig") or {}
    if graphql.get("AuthenticationType") != "AMAZON_COGNITO_USER_POOLS":
        problems.append("GraphQlApi: the authentication type is not Cognito user pools")
    if not is_ref(pool.get("AppIdClientRegex"), "AllowedClientIdRegex") or pool.get("DefaultAction") != "ALLOW":
        problems.append("GraphQlApi: AppIdClientRegex is not the shared expression")
    if graphql.get("IntrospectionConfig") != "DISABLED":
        problems.append("GraphQlApi: introspection is not disabled")
    events = (props(_resource(tree, "ops", "EventsApi")).get("EventConfig")) or {}
    providers = {p.get("AuthType"): p for p in as_list(events.get("AuthProviders"))}
    cognito = (providers.get("AMAZON_COGNITO_USER_POOLS") or {}).get("CognitoConfig") or {}
    if not is_ref(cognito.get("AppIdClientRegex"), "AllowedClientIdRegex"):
        problems.append("EventsApi: AppIdClientRegex is not the shared expression")
    if set(providers) != {"AMAZON_COGNITO_USER_POOLS", "AWS_IAM"}:
        problems.append("EventsApi: providers are not exactly Cognito and IAM")
    if [m.get("AuthType") for m in as_list(events.get("DefaultPublishAuthModes"))] != ["AWS_IAM"]:
        problems.append("EventsApi: the default publish mode is not IAM only")
    if [m.get("AuthType") for m in as_list(events.get("DefaultSubscribeAuthModes"))] != ["AMAZON_COGNITO_USER_POOLS"]:
        problems.append("EventsApi: the default subscribe mode is not Cognito only")
    namespace = props(_resource(tree, "ops", "OpsNamespace"))
    if [m.get("AuthType") for m in as_list(namespace.get("PublishAuthModes"))] != ["AWS_IAM"]:
        problems.append("OpsNamespace: publishing is not IAM only")
    if [m.get("AuthType") for m in as_list(namespace.get("SubscribeAuthModes"))] != ["AMAZON_COGNITO_USER_POOLS"]:
        problems.append("OpsNamespace: subscribing is not Cognito only")
    connect = props(_resource(tree, "api", "ConnectRoute"))
    authorizer = props(_resource(tree, "api", "WsAuthorizer"))
    if (
        connect.get("RouteKey") != "$connect"
        or connect.get("AuthorizationType") != "CUSTOM"
        or not is_ref(connect.get("AuthorizerId"), "WsAuthorizer")
    ):
        problems.append("ConnectRoute: $connect does not use the custom authorizer")
    if authorizer.get("AuthorizerType") != "REQUEST":
        problems.append("WsAuthorizer: the type is not REQUEST")
    return problems


def check_query_token_switch(tree: Tree) -> list[str]:
    """The query-string token is possible only through one parameter, in the authorizer and its identity source."""
    problems: list[str] = []
    if not is_ref(_stack_parameters(tree, "ApiStack").get("AcceptQueryToken"), "AcceptQueryToken"):
        problems.append("the root does not pass AcceptQueryToken unchanged to ApiStack")
    api = tree.nested["api"]
    if (api.get("Conditions") or {}).get("IsQueryTokenAccepted") != {
        "Fn::Equals": [{"Ref": "AcceptQueryToken"}, "true"]
    }:
        problems.append("IsQueryTokenAccepted is not AcceptQueryToken = true")
    variables = (props(_resource(tree, "api", "WsAuthorizerFunction")).get("Environment") or {}).get("Variables") or {}
    if variables.get("ACCEPT_QUERY_TOKEN") != {"Fn::If": ["IsQueryTokenAccepted", "true", {"Ref": "AWS::NoValue"}]}:
        problems.append("ACCEPT_QUERY_TOKEN is not set only when the query token is accepted")
    source = props(_resource(tree, "api", "WsAuthorizer")).get("IdentitySource")
    if source != {
        "Fn::If": ["IsQueryTokenAccepted", {"Ref": "AWS::NoValue"}, ["route.request.header.Sec-WebSocket-Protocol"]]
    }:
        problems.append("IdentitySource is not the Sec-WebSocket-Protocol header only unless the query token is open")
    if "AuthorizerResultTtlInSeconds" in props(_resource(tree, "api", "WsAuthorizer")):
        problems.append("WsAuthorizer sets AuthorizerResultTtlInSeconds")
    if (api["Parameters"]["AcceptQueryToken"]).get("AllowedValues") != ["true", "false"]:
        problems.append("AcceptQueryToken does not accept exactly true and false")
    return problems


def check_identity_rules(tree: Tree) -> list[str]:
    """The IdentityPresent rule refuses each bad identity case in both environments and passes the good one."""
    problems: list[str] = []
    cases = {
        "empty pool id": {"CognitoUserPoolId": ""},
        "empty web client": {"CognitoAppClientId": ""},
        "empty public client": {"CognitoPublicAppClientId": ""},
        "the two clients are equal": {"CognitoPublicAppClientId": WEB_CLIENT},
    }
    for env in ("dev", "prod"):
        for label, overrides in cases.items():
            if not refused_by_rule(tree, env, "IdentityPresent", overrides):
                problems.append(f"{env}: IdentityPresent does not refuse: {label}")
        if refused_by_rule(tree, env, "IdentityPresent", {}):
            problems.append(f"{env}: IdentityPresent refuses a valid identity")
    return problems


# --------------------------------------------------------------------------
# Fixture table
# --------------------------------------------------------------------------

CASES: dict[str, tuple[Check, tuple[str, ...]]] = {
    "regex_ops_unanchored_end": (check_one_expression, ("expressions differ", "OpsStack: AllowedClientIdRegex is not")),
    "regex_api_single_client": (check_one_expression, ("expressions differ", "ApiStack: AllowedClientIdRegex is not")),
    "regex_not_a_join": (check_one_expression, ("AllowedClientIdRegex is not",)),
    "lookalike_unanchored_start": (check_expression_refuses_lookalikes, ("OpsStack: accepts", "(search)")),
    "lookalike_unanchored_end": (check_expression_refuses_lookalikes, ("ApiStack: accepts", "(search)")),
    "lookalike_wildcard": (check_expression_refuses_lookalikes, ("ApiStack: accepts", "examplethirdclient00003")),
    "lookalike_unevaluable": (check_expression_refuses_lookalikes, ("OpsStack: the expression cannot be evaluated",)),
    "client_pattern_open": (check_client_id_parameters, ("CognitoAppClientId: AllowedPattern is not", "accepts '.*'")),
    "client_pattern_short_minimum": (
        check_client_id_parameters,
        ("CognitoPublicAppClientId: accepts 'aaaaaaaaaaaaaaaaaaa'",),
    ),
    "derived_pattern_open_ops": (check_client_id_parameters, ("ops: AllowedClientIdRegex accepts",)),
    "derived_pattern_open_api": (check_client_id_parameters, ("api: AllowedClientIdRegex accepts",)),
    "authorizer_ids_regex": (check_authorizer_client_set, ("ALLOWED_CLIENT_IDS is not the two client parameters",)),
    "authorizer_ids_one_client": (
        check_authorizer_client_set,
        ("ALLOWED_CLIENT_IDS is not the two client parameters",),
    ),
    "authorizer_ids_separator": (check_authorizer_client_set, ("ALLOWED_CLIENT_IDS is not the two client parameters",)),
    "authorizer_ids_literal": (check_authorizer_client_set, ("ALLOWED_CLIENT_IDS is not the two client parameters",)),
    "authorizer_pool_literal": (check_authorizer_client_set, ("USER_POOL_ID is not the pool parameter",)),
    "authorizer_client_not_passed": (
        check_authorizer_client_set,
        ("does not pass CognitoPublicAppClientId unchanged",),
    ),
    "graphql_regex_literal": (check_entry_points, ("GraphQlApi: AppIdClientRegex is not the shared expression",)),
    "graphql_auth_iam": (check_entry_points, ("GraphQlApi: the authentication type",)),
    "graphql_introspection_on": (check_entry_points, ("introspection is not disabled",)),
    "events_regex_literal": (check_entry_points, ("EventsApi: AppIdClientRegex is not the shared expression",)),
    "events_publish_cognito": (check_entry_points, ("EventsApi: the default publish mode is not IAM only",)),
    "events_subscribe_iam": (check_entry_points, ("EventsApi: the default subscribe mode",)),
    "events_provider_api_key": (check_entry_points, ("providers are not exactly Cognito and IAM",)),
    "namespace_publish_cognito": (check_entry_points, ("OpsNamespace: publishing is not IAM only",)),
    "namespace_subscribe_iam": (check_entry_points, ("OpsNamespace: subscribing is not Cognito only",)),
    "connect_route_open": (check_entry_points, ("ConnectRoute: $connect does not use the custom authorizer",)),
    "authorizer_type_token": (check_entry_points, ("WsAuthorizer: the type is not REQUEST",)),
    "query_token_hardcoded": (check_query_token_switch, ("does not pass AcceptQueryToken unchanged",)),
    "query_token_variable_unconditional": (check_query_token_switch, ("ACCEPT_QUERY_TOKEN is not set only when",)),
    "query_token_identity_source_open": (
        check_query_token_switch,
        ("IdentitySource is not the Sec-WebSocket-Protocol header only",),
    ),
    "query_token_identity_source_authorization": (
        check_query_token_switch,
        ("IdentitySource is not the Sec-WebSocket-Protocol header only",),
    ),
    "authorizer_result_ttl_set": (check_query_token_switch, ("WsAuthorizer sets AuthorizerResultTtlInSeconds",)),
    "query_token_condition_inverted": (check_query_token_switch, ("IsQueryTokenAccepted is not",)),
    "query_token_values_open": (check_query_token_switch, ("does not accept exactly true and false",)),
    "rule_identity_deleted": (check_identity_rules, ("IdentityPresent does not refuse: empty pool id",)),
    "rule_identity_equal_ids_removed": (
        check_identity_rules,
        ("IdentityPresent does not refuse: the two clients are equal",),
    ),
    "rule_identity_public_removed": (check_identity_rules, ("IdentityPresent does not refuse: empty public client",)),
    "rule_identity_web_removed": (check_identity_rules, ("IdentityPresent does not refuse: empty web client",)),
    "rule_identity_refuses_everything": (check_identity_rules, ("IdentityPresent refuses a valid identity",)),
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
