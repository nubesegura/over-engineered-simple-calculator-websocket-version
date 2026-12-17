"""Shared model, loader, fixture patcher and offline rule evaluator for the template tests.

The loader turns the CloudFormation short-form tags into the long-form dictionaries,
so a test can walk a template as plain data. A negative fixture is a small JSON file
that plants one defect in a copy of the real tree (set, copy, delete or append at a path),
so the defect is the only difference from a tree that passes. Offline only.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

Template = dict[str, Any]
Check = Callable[["Tree"], list[str]]

NESTED_NAMES = ("security", "data", "ops", "api")
ENVIRONMENTS = ("dev", "prod")
POLICY_FILES = {
    "root": "stack-policy-root-prod.json",
    "security": "stack-policy-security-prod.json",
    "data": "stack-policy-data-prod.json",
}
# Root parameters that are never written in a parameter file: they arrive at deploy time.
RUNTIME_PARAMETERS = frozenset({"CognitoUserPoolId", "CognitoAppClientId", "CognitoPublicAppClientId", "SupportEmail"})

# Placeholder run-time values that satisfy every parameter pattern (nothing here is a real identifier).
WEB_CLIENT = "examplewebclient000001"
PUBLIC_CLIENT = "examplecliclient000002"
RUNTIME_SAMPLE: dict[str, dict[str, str]] = {
    "dev": {
        "CognitoUserPoolId": "us-east-2_ExamplePool",
        "CognitoAppClientId": WEB_CLIENT,
        "CognitoPublicAppClientId": PUBLIC_CLIENT,
        "SupportEmail": "ops@example.invalid",
        "WsCertificateArn": "arn:aws:acm:us-east-2:123456789012:certificate/00000000-0000-0000-0000-000000000000",
        "WsDomainName": "wss.example.invalid",
    },
    "prod": {
        "CognitoUserPoolId": "us-east-2_ExamplePool",
        "CognitoAppClientId": WEB_CLIENT,
        "CognitoPublicAppClientId": PUBLIC_CLIENT,
        "SupportEmail": "ops@example.invalid",
    },
}

# Tags whose long form has no "Fn::" prefix.
_PLAIN_TAGS = frozenset({"Ref", "Condition"})


class _CfnLoader(yaml.SafeLoader):
    """Safe YAML loader that understands the CloudFormation short tags."""


def _construct(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    raise yaml.constructor.ConstructorError(None, None, "unsupported node", node.start_mark)


def _tag_constructor(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node) -> Any:
    value = _construct(loader, node)
    if tag_suffix == "GetAtt" and isinstance(value, str):
        # "Resource.Attribute" splits at the first dot only: attribute names such as "Outputs.Key" contain dots.
        value = value.split(".", 1)
    key = tag_suffix if tag_suffix in _PLAIN_TAGS else f"Fn::{tag_suffix}"
    return {key: value}


_CfnLoader.add_multi_constructor("!", _tag_constructor)


def load_cfn(path: str | Path) -> Template:
    """Load a CloudFormation template (YAML or JSON) into long-form dictionaries."""
    with open(path, encoding="utf-8") as handle:
        data = yaml.load(handle, Loader=_CfnLoader)  # noqa: S506  (subclass of SafeLoader)
    if not isinstance(data, dict):
        raise TypeError(f"{path} is not a mapping")
    return data


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# The tree under test and the fixture patcher
# --------------------------------------------------------------------------


@dataclass
class Tree:
    """Everything the checks read: the five templates, parameter files, registry and stack policies."""

    root: Template
    nested: dict[str, Template]
    params: dict[str, dict[str, Any]]
    stacks: dict[str, Any]
    policies: dict[str, dict[str, Any]]
    base: Path

    def templates(self) -> dict[str, Template]:
        return {"root": self.root, **self.nested}

    def document(self, target: str) -> Any:
        """The mutable document a fixture names: root, security, data, ops, api, params.<env>, policy.<name>, stacks."""
        kind, _, name = target.partition(".")
        if kind == "root":
            return self.root
        if kind in NESTED_NAMES:
            return self.nested[kind]
        if kind == "params":
            return self.params[name]
        if kind == "policy":
            return self.policies[name]
        if kind == "stacks":
            return self.stacks
        raise KeyError(f"unknown fixture target {target}")


def load_tree(repo_root: Path) -> Tree:
    base = repo_root / "aws" / "cloudformation"
    templates = base / "templates"
    return Tree(
        root=load_cfn(templates / "root.yaml"),
        nested={name: load_cfn(templates / "nested" / f"{name}.yaml") for name in NESTED_NAMES},
        params={env: _json(base / "parameters" / f"{env}-us-east-2.json") for env in ENVIRONMENTS},
        stacks=_json(templates / "stacks.json"),
        policies={name: _json(templates / file) for name, file in POLICY_FILES.items()},
        base=base,
    )


def _matches(item: Any, where: dict[str, Any]) -> bool:
    """A list item matches a selector on its own keys, or on the first branch of an Fn::If."""
    if isinstance(item, dict) and "Fn::If" in item:
        item = item["Fn::If"][1]
    return isinstance(item, dict) and all(item.get(key) == value for key, value in where.items())


def _step(node: Any, element: Any) -> Any:
    if isinstance(element, dict):
        for index, item in enumerate(node):
            if _matches(item, element["where"]):
                return index
        raise KeyError(f"no list item matches {element}")
    return element


def _resolve(document: Any, path: list[Any]) -> tuple[Any, Any]:
    """Return the parent container and the final key of a path."""
    node = document
    for element in path[:-1]:
        node = node[_step(node, element)]
    return node, _step(node, path[-1])


def apply_fixture(tree: Tree, fixture: dict[str, Any]) -> Tree:
    """Copy the tree and plant the defects of one fixture file."""
    planted = copy.deepcopy(tree)
    for target, operations in fixture["patches"].items():
        document = planted.document(target)
        for operation in operations:
            path = operation["path"]
            parent, key = _resolve(document, path)
            if operation["op"] == "set":
                parent[key] = copy.deepcopy(operation["value"])
            elif operation["op"] == "copy":
                source_parent, source_key = _resolve(document, operation["from"])
                parent[key] = copy.deepcopy(source_parent[source_key])
            elif operation["op"] == "delete":
                del parent[key]
            elif operation["op"] == "append":
                parent[key].append(copy.deepcopy(operation["value"]))
            else:
                raise ValueError(f"unknown operation {operation['op']}")
    return planted


# --------------------------------------------------------------------------
# Small helpers shared by the checks
# --------------------------------------------------------------------------


def walk(node: Any) -> Iterator[Any]:
    """Every node of a template, depth first."""
    yield node
    if isinstance(node, dict):
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def resources(template: Template, resource_type: str | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
    for name, body in (template.get("Resources") or {}).items():
        if resource_type is None or body.get("Type") == resource_type:
            yield name, body


def props(body: dict[str, Any]) -> dict[str, Any]:
    return body.get("Properties") or {}


def is_ref(node: Any, name: str) -> bool:
    return bool(node == {"Ref": name})


def sub_text(node: Any) -> str | None:
    """The text of an Fn::Sub value (plain or with a variable map), else None."""
    if isinstance(node, dict) and "Fn::Sub" in node:
        value = node["Fn::Sub"]
        return value if isinstance(value, str) else str(value[0])
    return None


def expand_sub(text: str, values: dict[str, str]) -> str:
    """Replace ${Name} with the parameter value; unknown names are kept so a mismatch shows."""
    return re.sub(r"\$\{([A-Za-z0-9:.]+)\}", lambda m: values.get(m.group(1), m.group(0)), text)


def statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in as_list(policy.get("Statement")) if isinstance(s, dict)]


def tree_functions(tree: Tree) -> dict[str, dict[str, Any]]:
    return dict(resources(tree.nested["api"], "AWS::Serverless::Function"))


# --------------------------------------------------------------------------
# Offline evaluator for parameters and Rules
# --------------------------------------------------------------------------


def evaluate(node: Any, values: dict[str, str]) -> Any:
    """Evaluate the intrinsic functions that Rules and the client id expression use."""
    if isinstance(node, list):
        return [evaluate(item, values) for item in node]
    if isinstance(node, dict) and len(node) == 1:
        key, argument = next(iter(node.items()))
        if key == "Ref":
            return values[argument]
        args = evaluate(argument, values)
        if key == "Fn::Equals":
            return bool(args[0] == args[1])
        if key == "Fn::Not":
            return not args[0]
        if key == "Fn::And":
            return all(args)
        if key == "Fn::Or":
            return any(args)
        if key == "Fn::Contains":
            return bool(args[1] in args[0])
        if key == "Fn::Join":
            return str(args[0]).join(str(part) for part in args[1])
        raise ValueError(f"function {key} is not supported by the offline evaluator")
    return node


def parameter_problem(template: Template, name: str, value: str) -> str | None:
    """Why CloudFormation would refuse a parameter value (allowed values, pattern, range), or None."""
    spec = (template.get("Parameters") or {}).get(name)
    if spec is None:
        return f"{name}: not a parameter of the template"
    if "AllowedValues" in spec and value not in [str(v) for v in spec["AllowedValues"]]:
        return f"{name}: {value!r} is not an allowed value"
    if "AllowedPattern" in spec and re.fullmatch(spec["AllowedPattern"], value) is None:
        return f"{name}: {value!r} does not match the allowed pattern"
    if spec.get("Type") == "Number":
        try:
            number = float(value)
        except ValueError:
            return f"{name}: {value!r} is not a number"
        if "MinValue" in spec and number < spec["MinValue"]:
            return f"{name}: {value!r} is below the minimum"
        if "MaxValue" in spec and number > spec["MaxValue"]:
            return f"{name}: {value!r} is above the maximum"
    return None


def resolved_values(root: Template, file_params: dict[str, Any], env: str, overrides: dict[str, str]) -> dict[str, str]:
    """Defaults, then the deploy-time sample, then the parameter file, then the case under test."""
    values = {n: str(s["Default"]) for n, s in (root.get("Parameters") or {}).items() if "Default" in s}
    values.update(RUNTIME_SAMPLE[env])
    values.update({k: str(v) for k, v in file_params.items()})
    values.update(overrides)
    return values


def refusals(root: Template, values: dict[str, str]) -> list[str]:
    """Everything that would stop the deploy: refused parameter values, then failed Rules."""
    problems = [p for name, value in values.items() if (p := parameter_problem(root, name, value))]
    for rule, body in (root.get("Rules") or {}).items():
        condition = body.get("RuleCondition")
        if condition is not None and not evaluate(condition, values):
            continue
        for assertion in body.get("Assertions") or []:
            if not evaluate(assertion["Assert"], values):
                problems.append(f"rule {rule}: {assertion.get('AssertDescription')}")
    return problems


def refused_by_rule(tree: Tree, env: str, rule: str, overrides: dict[str, str]) -> bool:
    """True when the named rule (not a parameter pattern) fails for the case: the env file plus the overrides."""
    values = resolved_values(tree.root, tree.params[env]["Parameters"], env, overrides)
    return any(p.startswith(f"rule {rule}:") for p in refusals(tree.root, values))


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parents[4]


@pytest.fixture(scope="session")
def fixtures_dir(repo_root: Path) -> Path:
    return repo_root / "aws" / "scripts" / "tests" / "fixtures" / "templates"


@pytest.fixture(scope="session")
def tree(repo_root: Path) -> Tree:
    return load_tree(repo_root)


@pytest.fixture(scope="session")
def cfn_load() -> Callable[[str | Path], Template]:
    return load_cfn


def run_planted(tree: Tree, fixtures_dir: Path, module: str, name: str, check: Check) -> list[str]:
    """Plant one fixture file in a copy of the tree and run the check on it."""
    fixture = _json(fixtures_dir / module / f"{name}.json")
    return check(apply_fixture(tree, fixture))


def fixture_names(fixtures_dir: Path, module: str) -> set[str]:
    return {path.stem for path in (fixtures_dir / module).glob("*.json")}
