"""Builds docs/architecture-scenarios.html from scenes.py, stacks.py, layout.py, icons/ and engine.html.

Usage (from the repository root):
    python scripts/diagrams/architecture/build.py            write the page
    python scripts/diagrams/architecture/build.py --check    exit 1 when the committed page is not what the sources give
    python scripts/diagrams/architecture/build.py --out FILE write the page somewhere else

Before writing, the data is checked against the real sources: every resource of template.yaml must have one row in
stacks.py (and no row may name a resource that does not exist), every resource type needs an official icon, the
stack names drawn in the Stacks scene must be the ones of samconfig.toml, and the scenes must be consistent (nodes
and edges of the scene, at most 14 nodes and 9 steps, text that fits its box, known icons, no private data).
Needs PyYAML (installed in CI with moto).
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

import tomllib
import yaml
from layout import NODE, SIZE, ZONES
from scenes import EDGES, NODES, SCENES
from stacks import RESOURCES, STACK_DESC, STACK_EDGES, STACK_NODES, STEPS

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PAGE = REPO / "docs" / "architecture-scenarios.html"
AS_OF = "2026-12-02"
REGION = "us-east-2"
SOURCES = (
    "template.yaml, samconfig.toml, parameters/, src/backend, src/cli, graphql/, appsync/events/, "
    ".github/workflows/, docs/architecture.md, docs/technical.md"
)
LIMITS = {"nodes": 14, "steps": 9, "title": 18}
PRIVACY = (
    (r"(?<!\d)\d{12}(?!\d)", "12-digit number"),
    (r"[\w.+-]+@[\w-]+\.\w{2,}", "email"),
    (r"arn:aws[\w-]*:[\w-]*:[\w-]*:\d+", "ARN with an account"),
)
KINDS = {
    "call": "synchronous call",
    "event": "event or trust",
    "data": "data copy or metric",
    "control": "control plane or deployment",
    "alert": "alert or deny",
}
ICON_BY_TYPE = {
    "AWS::Cognito::UserPool": "cognito",
    "AWS::Cognito::UserPoolClient": "cognito",
    "AWS::Cognito::UserPoolGroup": "cognito",
    "AWS::DynamoDB::Table": "ddb-table",
    "AWS::Serverless::LayerVersion": "lambda",
    "AWS::Serverless::Function": "lambda-function",
    "AWS::Lambda::Permission": "lambda-function",
    "AWS::Logs::LogGroup": "cw-logs",
    "AWS::CloudWatch::Alarm": "cw-alarm",
    "AWS::IAM::Role": "iam-role",
    "AWS::AppSync::GraphQLApi": "appsync",
    "AWS::AppSync::GraphQLSchema": "appsync",
    "AWS::AppSync::DataSource": "appsync",
    "AWS::AppSync::Resolver": "appsync",
    "AWS::AppSync::Api": "appsync",
    "AWS::AppSync::ChannelNamespace": "appsync",
    "AWS::ApiGatewayV2::Api": "api-gateway",
    "AWS::ApiGatewayV2::Authorizer": "api-gateway",
    "AWS::ApiGatewayV2::Integration": "api-gateway",
    "AWS::ApiGatewayV2::Route": "api-gateway",
    "AWS::ApiGatewayV2::RouteResponse": "api-gateway",
    "AWS::ApiGatewayV2::Stage": "api-gateway",
    "AWS::ApiGatewayV2::DomainName": "api-gateway",
    "AWS::ApiGatewayV2::ApiMapping": "api-gateway",
    "AWS::SSM::Parameter": "ssm-parameter-store",
    "AWS::SQS::Queue": "sqs-queue",
}
GROUP_BY_SERVICE = {
    "Cognito": "Cognito",
    "DynamoDB": "DynamoDB",
    "Serverless": "Lambda",
    "Lambda": "Lambda",
    "IAM": "IAM",
    "Logs": "CloudWatch Logs",
    "CloudWatch": "CloudWatch alarms",
    "AppSync": "AppSync",
    "ApiGatewayV2": "API Gateway (WebSocket)",
    "SQS": "SQS",
    "SSM": "Systems Manager",
}
# Plain words for the conditions of template.yaml that decide whether a resource exists.
CONDITION_TEXT = {
    "UseOwnPool": "Only in own Cognito mode (prod; dev uses the shared pool of the webpage repository).",
    "UseCustomDomain": "Only with a ws custom domain (dev: WsBaseDomain and WsCertificateArn set).",
}
NAME_KEYS = (
    "UserPoolName",
    "DomainName",
    "ClientName",
    "GroupName",
    "TableName",
    "LayerName",
    "FunctionName",
    "RoleName",
    "LogGroupName",
    "AlarmName",
    "QueueName",
    "Name",
    "StageName",
    "RouteKey",
)


# ---------------------------------------------------------------- template and samconfig
class CfnLoader(yaml.SafeLoader):
    """Safe loader that keeps the CloudFormation short tags as {"Fn::X": value}."""


def _tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    name = "Ref" if suffix == "Ref" else f"Fn::{suffix}"
    if isinstance(node, yaml.ScalarNode):
        value: Any = loader.construct_scalar(node)
        if suffix == "GetAtt":
            value = str(value).split(".", 1)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)  # type: ignore[arg-type]
    return {name: value}


CfnLoader.add_multi_constructor("!", _tag)


def read_sources(repo: Path, err: list[str]) -> tuple[dict[str, Any], dict[str, str]]:
    """Parsed template.yaml and the stack name of each environment of samconfig.toml."""
    template = yaml.load(
        (repo / "template.yaml").read_text(encoding="utf-8"), Loader=CfnLoader
    )
    config = tomllib.loads((repo / "samconfig.toml").read_text(encoding="utf-8"))
    stacks: dict[str, str] = {}
    for env, section in config.items():
        if not isinstance(section, dict):
            continue  # version = 0.1
        name = section.get("global", {}).get("parameters", {}).get("stack_name")
        if isinstance(name, str):
            stacks[env] = name
            if not (repo / "parameters" / f"{env}.json").is_file():
                err.append(f"samconfig.toml [{env}] has no parameters/{env}.json")
    if not stacks:
        err.append("samconfig.toml names no stack")
    return template, stacks


def resource_name(props: dict[str, Any]) -> str:
    """Deployed name with <env>, or "" when the template lets the service choose it."""
    raw: Any = None
    for key in NAME_KEYS:
        if key in props:
            raw = props[key]
            break
    if isinstance(raw, dict) and raw.get("Ref") == "EnvType":
        return "<env>"
    if isinstance(raw, dict) and isinstance(raw.get("Fn::Sub"), str):
        raw = raw["Fn::Sub"]
    if not isinstance(raw, str):
        return ""
    subs = {
        "EnvType": "<env>",
        "WsBaseDomain": "<web domain>",
        "AWS::Region": REGION,
        "AWS::Partition": "aws",
    }
    name = re.sub(r"\$\{([^}]+)\}", lambda m: subs.get(m.group(1), m.group(0)), raw)
    return "" if "${" in name else name


# ---------------------------------------------------------------- stacks scene and table
def build_stacks(
    template: dict[str, Any], stacks: dict[str, str], err: list[str]
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Nodes, edges and the scene of the Stacks tab, and the STACKS table."""
    patterns = {name.removesuffix(f"-{env}") + "-<env>" for env, name in stacks.items()}
    if len(patterns) != 1 or any(not n.endswith(f"-{e}") for e, n in stacks.items()):
        err.append(
            f"samconfig.toml stack names do not follow one <name>-<env> pattern: {stacks}"
        )
    stack = min(patterns) if patterns else ""
    for env, name in stacks.items():
        n = STACK_NODES.get(f"s_{env}")
        if not n or n["sub"] != name:
            err.append(
                f"stacks.py: node s_{env} must show the stack {name} of samconfig.toml"
            )
    nodes = {k: {**v, "scene": "stacks"} for k, v in STACK_NODES.items()}
    edges = {
        k: {**v, "scene": "stacks", "state": "off"} for k, v in STACK_EDGES.items()
    }
    lit: list[str] = []
    steps: list[dict[str, Any]] = []
    for st in STEPS:
        mine = [
            x
            for item in st.get("flow", [])
            for x in (item if isinstance(item, list) else [item])
        ]
        delta: dict[str, Any] = {"title": st["title"], "text": st["text"]}
        delta["edges"] = {**dict.fromkeys(lit, "off"), **dict.fromkeys(mine, "on")}
        if st.get("all"):  # the closing step shows every stack edge at once
            delta["edges"] = dict.fromkeys(edges, "on")
            mine = list(edges)
        for k in ("flow", "pulse"):
            if st.get(k):
                delta[k] = st[k]
        steps.append(delta)
        lit = mine
    scene = {
        "id": "stacks",
        "tab": f"{len(SCENES) + 1}. Stacks",
        "desc": (
            "What is deployed: template.yaml is one SAM (CloudFormation) stack per environment, named in "
            "samconfig.toml. The table below lists every resource of the template."
        ),
        "steps": steps,
        "late": [],
        "startDelta": {},
    }

    res: dict[str, Any] = template.get("Resources", {})
    missing, extra = (
        sorted(set(res) - set(RESOURCES)),
        sorted(set(RESOURCES) - set(res)),
    )
    if missing:
        err.append(
            f"stacks.py RESOURCES lacks {missing}: describe every resource of template.yaml"
        )
    if extra:
        err.append(
            f"stacks.py RESOURCES names resources that are not in template.yaml: {extra}"
        )
    rows: list[dict[str, Any]] = []
    for logical, body in res.items():
        if logical not in RESOURCES:
            continue
        rtype = body["Type"]
        desc, where = RESOURCES[logical]
        cond = body.get("Condition")
        if cond:
            if cond not in CONDITION_TEXT:
                err.append(f"{logical}: condition {cond} has no text in CONDITION_TEXT")
            else:
                desc = f"{desc} {CONDITION_TEXT[cond]}"
        icon = ICON_BY_TYPE.get(rtype)
        if not icon:
            err.append(f"{logical}: no icon for type {rtype}; add it to ICON_BY_TYPE")
            continue
        service = rtype.split("::")[1]
        row: dict[str, Any] = {
            "group": GROUP_BY_SERVICE.get(service, service),
            "icon": icon,
            "logical": logical,
            "type": rtype,
            "desc": desc,
        }
        name = resource_name(body.get("Properties", {}) or {})
        if name:
            row["name"] = name
        if where:
            row["node"] = where
        rows.append(row)
    order = list(dict.fromkeys(GROUP_BY_SERVICE.values()))
    rows.sort(
        key=lambda r: order.index(r["group"]) if r["group"] in order else len(order)
    )
    table = [
        {
            "id": "stk-app",
            "title": "calculator stack",
            "tool": "SAM",
            "icon": "cfn-stack",
            "name": stack,
            "desc": STACK_DESC,
            "node": "s_dev",
            "scene": "stacks",
            "resources": rows,
        }
    ]
    return nodes, edges, scene, table


# ---------------------------------------------------------------- scenes
def check_and_states(
    nodes: dict[str, Any],
    edges: dict[str, Any],
    scenes: list[dict[str, Any]],
    table: list[dict[str, Any]],
    err: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validates the scenes and returns STATES and the SCENES of the page (without build-only keys)."""
    zones = {z["id"] for z in ZONES}
    for nid, n in nodes.items():
        w = n.get("w", NODE[0])
        room = w - (58 if n.get("icon") else 20)
        if len(n["title"]) > LIMITS["title"] or len(n["title"]) * 7.8 > room:
            err.append(
                f"node {nid}: title '{n['title']}' does not fit a {w} wide box; shorten it or widen the box"
            )
        for line in str(n.get("sub", "")).split("\n"):
            if len(line) * 6.6 > room:
                err.append(f"node {nid}: sub '{line}' does not fit a {w} wide box")
        if n.get("zone") and n["zone"] not in zones:
            err.append(f"node {nid}: unknown zone {n['zone']}")
        if not n.get("detail"):
            err.append(f"node {nid}: detail missing")
    for eid, e in edges.items():
        for end in ("from", "to"):
            if e[end] not in nodes:
                err.append(f"edge {eid}: {end} {e[end]} is not a node")
            elif nodes[e[end]]["scene"] != e["scene"]:
                err.append(f"edge {eid}: {end} {e[end]} belongs to another scene")
        if e["kind"] not in KINDS:
            err.append(f"edge {eid}: unknown kind {e['kind']}")
    states: dict[str, Any] = {}
    out: list[dict[str, Any]] = []
    ids = [s["id"] for s in scenes]
    if len(set(ids)) != len(ids):
        err.append(f"duplicate scene ids: {ids}")
    for sc in scenes:
        sid = sc["id"]
        mine_n = {k for k, n in nodes.items() if n["scene"] == sid}
        mine_e = {k for k, e in edges.items() if e["scene"] == sid}
        if len(sc["steps"]) > LIMITS["steps"]:
            err.append(
                f"scene {sid}: {len(sc['steps'])} steps (limit {LIMITS['steps']})"
            )
        if len(mine_n) > LIMITS["nodes"]:
            err.append(f"scene {sid}: {len(mine_n)} nodes (limit {LIMITS['nodes']})")
        start: dict[str, Any] = {
            "nodes": {k: {"mode": "hidden"} for k in nodes if k not in mine_n},
            "edges": {k: "off" for k in edges if k not in mine_e or k in sc["late"]},
            "labels": {},
        }
        for k, v in sc["startDelta"].get("nodes", {}).items():
            start["nodes"][k] = {**start["nodes"].get(k, {}), **v}
        start["edges"].update(sc["startDelta"].get("edges", {}))
        states[sid] = start
        used: set[str] = set()
        for i, st in enumerate(sc["steps"]):
            tag = f"scene {sid} step {i + 1}"
            refs_n = (
                set(st.get("nodes", {}))
                | set(st.get("pulse", []))
                | set(st.get("alarm", []))
            )
            refs_e = set(st.get("edges", {})) | set(st.get("labels", {}))
            for item in st.get("flow", []):
                for raw in item if isinstance(item, list) else [item]:
                    refs_e.add(raw.lstrip("~!"))
            for k in refs_n - mine_n:
                err.append(f"{tag}: node {k} is not a node of this scene")
            for k in refs_e - mine_e:
                err.append(f"{tag}: edge {k} is not an edge of this scene")
            used |= refs_e
            if not st.get("title") or not st.get("text"):
                err.append(f"{tag}: title and text are required")
        for k in sorted(mine_e - used):
            err.append(f"scene {sid}: edge {k} is never used by a step")
        out.append(
            {k: v for k, v in sc.items() if k not in ("late", "startDelta")}
            | {"start": sid}
        )
    first_scene: dict[str, str] = {}
    for sc in scenes:
        for k, n in nodes.items():
            if n["scene"] == sc["id"]:
                first_scene.setdefault(k, sc["id"])
    for st in table:
        for r in st["resources"]:
            if r.get("node"):
                if r["node"] not in nodes:
                    err.append(
                        f"table {st['id']}.{r['logical']}: node {r['node']} does not exist"
                    )
                else:
                    r["scene"] = first_scene[r["node"]]
    return states, out


# ---------------------------------------------------------------- output
def js(value: Any) -> str:
    """JavaScript literal: identifier keys unquoted (so the checker sees `icon:"key"`), JSON values."""
    if isinstance(value, dict):
        parts = []
        for k, v in value.items():
            key = k if re.fullmatch(r"[A-Za-z_$][\w$]*", k) else json.dumps(k)
            parts.append(f"{key}:{js(v)}")
        return "{" + ", ".join(parts) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(js(v) for v in value) + "]"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return json.dumps(value, ensure_ascii=False)


def block(name: str, value: dict[str, Any] | list[Any]) -> str:
    items = value.items() if isinstance(value, dict) else enumerate(value)
    lines = []
    for k, v in items:
        lines.append(
            f"  {js(v)}," if isinstance(value, list) else f"  {js({k: v})[1:-1]},"
        )
    o, c = ("[", "]") if isinstance(value, list) else ("{", "}")
    return f"const {name} = {o}\n" + "\n".join(lines) + f"\n{c};\n"


def render(repo: Path) -> tuple[bytes, list[str], str]:
    err: list[str] = []
    template, stacks = read_sources(repo, err)
    s_nodes, s_edges, s_scene, table = build_stacks(template, stacks, err)
    nodes = {**NODES, **s_nodes}
    edges = {**EDGES, **s_edges}
    scenes = [*SCENES, s_scene]
    states, page_scenes = check_and_states(nodes, edges, scenes, table, err)

    used_icons = {n["icon"] for n in nodes.values()} | {
        z["icon"] for z in ZONES if z.get("icon")
    }
    used_icons |= {st["icon"] for st in table} | {
        r["icon"] for st in table for r in st["resources"]
    }
    icons: dict[str, str] = {}
    for key in sorted(used_icons):
        f = HERE / "icons" / f"{key}.svg"
        if not f.is_file():
            err.append(
                f"icon {key}: {f.relative_to(repo)} missing (copy it from the official pack, see README)"
            )
            continue
        icons[key] = "data:image/svg+xml;base64," + base64.b64encode(
            f.read_bytes()
        ).decode("ascii")
    extra = sorted(
        p.stem for p in (HERE / "icons").glob("*.svg") if p.stem not in used_icons
    )
    if extra:
        err.append(f"icons not used by the page (remove them): {extra}")

    meta = {
        "title": "Calculator, WebSocket version: scenarios",
        "subtitle": (
            "How a WebSocket session, a GraphQL call and the live monitor travel through what template.yaml builds, "
            "what is refused, how failures are handled, and how the stack is deployed. The CLIs and GitHub have no "
            "official AWS icon: generic AWS icons are used and named in each box."
        ),
        "asOf": AS_OF,
        "source": SOURCES,
        "envs": sorted(stacks),
        "size": SIZE,
        "node": NODE,
    }
    strip = ("scene",)
    data = "".join(
        [
            block("META", meta),
            block("ICONS", icons),
            block(
                "KINDS",
                {
                    k: v
                    for k, v in KINDS.items()
                    if any(e["kind"] == k for e in edges.values())
                },
            ),
            block("ZONES", ZONES),
            block(
                "NODES",
                {
                    k: {a: b for a, b in v.items() if a not in strip}
                    for k, v in nodes.items()
                },
            ),
            block(
                "EDGES",
                {
                    k: {a: b for a, b in v.items() if a not in strip}
                    for k, v in edges.items()
                },
            ),
            block("STATES", states),
            block("SCENES", page_scenes),
            block("STACKS", table),
        ]
    )
    text_only = data.split("const ICONS", 1)[0] + data.split("const KINDS", 1)[1]
    for pattern, what in PRIVACY:
        found = re.search(pattern, text_only)
        if found:
            err.append(f"privacy: {what} found: {found.group()}")

    engine = (HERE / "engine.html").read_text(encoding="utf-8")
    start = engine.index("\nconst META = {") + 1
    end = engine.index("/* =====", engine.index("// STACKS (optional)"))
    head = engine[:start].replace(
        "<title>Scenario animation</title>", f"<title>{meta['title']}</title>"
    )
    note = "// Generated by scripts/diagrams/architecture/build.py from scenes.py, stacks.py and template.yaml.\n"
    html = head + note + data + "\n" + engine[end:]
    summary = (
        f"scenes={len(page_scenes)} steps={sum(len(s['steps']) for s in page_scenes)} nodes={len(nodes)} "
        f"edges={len(edges)} stacks={len(table)} resources={sum(len(s['resources']) for s in table)} icons={len(icons)}"
    )
    return html.replace("\r\n", "\n").encode("utf-8"), err, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--out",
        type=Path,
        default=PAGE,
        help="where to write the page (default: %(default)s)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare with the committed page instead of writing",
    )
    args = parser.parse_args(argv)
    page, err, summary = render(REPO)
    if err:
        print("\n".join("FAIL " + e for e in err))
        return 1
    if args.check:
        if PAGE.is_file() and PAGE.read_bytes() == page:
            print(f"OK {PAGE.relative_to(REPO)} is up to date ({summary})")
            return 0
        print(
            f"FAIL {PAGE.relative_to(REPO)} is stale: run python scripts/diagrams/architecture/build.py"
        )
        return 1
    args.out.write_bytes(page)
    print(f"OK {args.out} {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
