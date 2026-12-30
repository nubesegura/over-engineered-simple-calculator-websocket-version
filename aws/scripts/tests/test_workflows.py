"""Workflow pattern tests (CI, deploy and destroy workflows): what a workflow edit must not silently remove.

Each check returns a list of violations. It must return an empty list on the real files and the listed
messages on a copy with one planted defect (a small file under ``fixtures/workflows/<module>``, a list of
text edits applied to the in-memory copy). Offline only.

Updating the pinned digest: regenerate the security-scan files from the rules repository (never edit them
by hand), run this module, and copy the digest it prints into ``PINNED_DIGEST`` in the same change.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

DOCS_CALL = "bash scripts/ci_local.sh docs"
CI_WORKFLOWS = ("ci.yml", "aws-ci.yml", "azure-ci.yml")
SCAN_WORKFLOWS = ("security-scan.yml", "custom-rules-scan.yml")
WORKFLOWS_DIR = ".github/workflows"
ACTIONS_DIR = ".github/actions"
SCAN_DIR = ".github/security-scan"
SCAN_WORKFLOW = f"{WORKFLOWS_DIR}/security-scan.yml"

# The CI switch: skipped only when the repository variable says so, and never for a manual run.
CI_GATE = "vars.RUN_CI_ON_GITHUB != 'false' || github.event_name == 'workflow_dispatch'"
# The custom rules scan runs only for pushes and for same-repository, non-Dependabot pull requests: the job
# reads a secret token. Compared as a whole (whitespace normalized), so turning an && into || fails.
CUSTOM_RULES_GATE = (
    "vars.RUN_CI_ON_GITHUB != 'false' && (github.event_name != 'pull_request' || "
    "(github.event.pull_request.user.login != 'dependabot[bot]' && "
    "github.event.pull_request.head.repo.full_name == github.repository))"
)
MAX_TIMEOUT_MINUTES = 45  # the longest job (Snyk) of the baseline

# SHA-256 over the generated security-scan workflow and everything under .github/security-scan
# (dependabot.yml is generated too but carries a hand-added directory, so the generator check covers it).
PINNED_DIGEST = "da288c10f7066d434eab04276cdff7d31aeffdc62f3094f13b53c8d57fbbdb94"

FULL_SHA = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
# pip, pip3, pip3.14, pipx, uv pip and uv tool installs (``uv pip install`` matches as ``pip install``). The
# detector reads each logical line of a run block: a command inside ``bash -c "..."`` carries its closing quote, so
# it cannot be parsed and is reported (conservative); ``pip download`` and shell variables as commands are not seen.
PIP_INSTALL = re.compile(r"(?:^|[\s/\"'(])(?:pip(?:3(?:\.\d+)?)?|pipx|uv\s+tool)\s+install\b([^&;|]*)")
HASH_OPTION = re.compile(r"--hash=sha256:[0-9a-f]{64}")
# Installs without hashes that are accepted: the project's own pinned dev sets (not CI tool locks) and the
# rules repository's requirements, checked out at its newest version on purpose.
UNHASHED_REQUIREMENT_FILES = frozenset(
    {
        "aws/src/requirements-dev.txt",
        "aws/scripts/requirements-dev.txt",
        "requirements-dev.txt",
        "checkov-custom-rules/requirements.txt",
    }
)
# Editable installs are accepted only for the repository's own packages, never for a VCS URL or an index name.
EDITABLE_PATHS = frozenset({"aws/src/calc_core", "cli"})
HARMLESS_PIP_OPTIONS = frozenset({"--disable-pip-version-check", "--quiet", "-q"})
# Hash-locked sets that are read at run time from a checkout of another repository.
RUNTIME_LOCK_PREFIX = "security-scan-rules/"

BASELINE_CONCURRENCY = {
    "ci.yml": (
        "${{ github.workflow == 'CI' && github.event_name == 'pull_request' && format('ci-pr-{0}', github.ref) "
        "|| format('ci-run-{0}-{1}', github.workflow, github.run_id) }}",
        "${{ github.event_name == 'pull_request' }}",
    ),
    "aws-ci.yml": ("aws-ci-run-${{ github.workflow }}-${{ github.run_id }}", False),
    "azure-ci.yml": ("azure-ci-run-${{ github.workflow }}-${{ github.run_id }}", False),
    "security-scan.yml": ("security-scan-${{ github.ref }}", "${{ github.event_name == 'pull_request' }}"),
}
BRANCHES = {"branches": ["develop", "main"]}
BASELINE_TRIGGERS: dict[str, dict[str, Any]] = {
    "ci.yml": {"pull_request": {"branches": ["develop", "main"]}, "workflow_call": None},
    "aws-ci.yml": {"workflow_call": None},
    "azure-ci.yml": {"workflow_call": None},
    "custom-rules-scan.yml": {"push": BRANCHES, "pull_request": BRANCHES},
}

# The deploy and destroy workflows (task 4.5). They share the checks above that read every workflow (pins, hashes,
# checkout credentials) and have their own, below: their gates differ from the CI gate and they hold ``id-token``.
DEPLOY_WORKFLOWS = ("deploy.yml", "deploy-dev.yml", "deploy-prod.yml", "destroy-dev.yml")
REUSABLE_DEPLOY = "./.github/workflows/deploy.yml"
COGNITO_SECRETS = ("COGNITO_USER_POOL_ID", "COGNITO_APP_CLIENT_ID", "COGNITO_PUBLIC_APP_CLIENT_ID")
# The three Cognito values are environment secrets (never variables): a variable mapped into a step env prints in the
# public step header. The two steps of deploy.yml that read them, by name.
DEPLOY_SECRETS = ("ROLE_ARN", "AWS_ACCOUNT_ID", "SUPPORT_EMAIL", *COGNITO_SECRETS)
COGNITO_STEPS = ("Validate Cognito configuration", "Deploy (cfn_deploy.py)")
COGNITO_VARIABLE = re.compile(r"vars\s*\.\s*COGNITO_")
# Prod has no reviewer gate (accepted, row PROD-NO-REVIEWER-GATE): no workflow text may promise an approval, and
# deploy.yml names the compensating gates.
APPROVAL_PROMISE = re.compile(r"manual approval|approval gate|and the approval|required reviewers", re.IGNORECASE)
COMPENSATING_GATES = (
    "Prod has no reviewer gate",
    "PROD-NO-REVIEWER-GATE",
    "ref main only",
    "DEPLOY_PROD_ON_PUSH",
    "PROD_NESTED_POLICY_REHEARSAL and the OIDC subject",
)
# caller -> (environment, mode passed to deploy.yml): the prod caller has no input and passes the literal deploy.
CALLERS = {"deploy-dev.yml": ("dev", "${{ inputs.mode || 'deploy' }}"), "deploy-prod.yml": ("prod", "deploy")}
# A push needs both switches (each environment has its own variable); a manual run ignores them; and the ref must be the
# branch of the environment, so a run from another branch stops before CI.
# Compared whole (whitespace normalized).
DEPLOY_GATES = {
    "deploy-dev.yml": (
        "(github.event_name == 'workflow_dispatch'"
        " || (vars.RUN_CI_ON_GITHUB != 'false' && vars.DEPLOY_ON_PUSH == 'true'))"
        " && github.ref == 'refs/heads/develop'"
    ),
    "deploy-prod.yml": (
        "(github.event_name == 'workflow_dispatch'"
        " || (vars.RUN_CI_ON_GITHUB != 'false' && vars.DEPLOY_PROD_ON_PUSH == 'true'))"
        " && github.ref == 'refs/heads/main'"
    ),
}
DESTROY_JOB_GATE = "github.ref == 'refs/heads/develop'"
BRANCH_STEP = "Reject a branch that cannot run the environment"
BRANCH_FRAGMENTS = (
    'case "$TARGET:$REF" in dev:refs/heads/develop | prod:refs/heads/main) ;;',
    "*) echo \"::error::Branch $REF cannot run the '$TARGET' environment\" exit 1 ;; esac",
)
# Dispatch inputs are compared without their descriptions.
DEPLOY_TRIGGERS: dict[str, dict[str, Any]] = {
    "deploy-dev.yml": {
        "push": {"branches": ["develop"]},
        "workflow_dispatch": {
            "inputs": {
                "mode": {"type": "choice", "options": ["deploy", "review-only", "evidence"], "default": "deploy"}
            }
        },
    },
    "deploy-prod.yml": {"push": {"branches": ["main"]}, "workflow_dispatch": None},
    "destroy-dev.yml": {
        "workflow_dispatch": {
            "inputs": {
                "mode": {"type": "choice", "options": ["plan", "destroy"], "default": "plan"},
                "confirm": {"type": "string", "required": False},
            }
        }
    },
}
FRONT_CHECK_ENV = {
    "ROLE_ARN_SET": "${{ inputs.role-arn != '' }}",
    "AWS_ACCOUNT_ID_SET": "${{ inputs.account-id != '' }}",
    "SUPPORT_EMAIL_SET": "${{ inputs.support-email-set }}",
}
FRONT_CHECK_FRAGMENTS = (
    "for secret in ROLE_ARN AWS_ACCOUNT_ID; do",
    '[ "${!flag}" = "true" ] ||',
    'if [ -n "$SUPPORT_EMAIL_SET" ] && [ "$SUPPORT_EMAIL_SET" != "true" ]; then',
    '[ "$missing" -eq 0 ] || exit 1',
)
IAC_TOOL_EXPRESSION = "${{ vars.IAC_TOOL || 'cloudformation' }}"
IAC_TOOL_STEP = "Reject an unsupported IaC selector"
MODE_FRAGMENTS = (
    'deploy | evidence) ;; review-only) if [ "$TARGET" != "dev" ]; then',
    '*) echo "::error::Mode must be deploy, review-only or evidence',
)
DESTROY_FRAGMENTS = (
    'if [ "$GITHUB_REF" != "refs/heads/develop" ]; then',
    'plan) ;; destroy) if [ "$CONFIRM" != "$REPO_NAME" ]; then',
    '*) echo "::error::Mode must be plan or destroy',
)
# The only jobs with ``id-token: write``: the two that reach AWS and the callers that must hand the right to deploy.yml.
ID_TOKEN_JOBS = frozenset(
    {
        ("deploy.yml", "deploy"),
        ("destroy-dev.yml", "destroy"),
        ("deploy-dev.yml", "deploy"),
        ("deploy-prod.yml", "deploy"),
    }
)
DEPLOY_CONCURRENCY = (
    ("deploy.yml", "deploy", "iac-${{ inputs.environment }}"),
    ("destroy-dev.yml", "destroy", "iac-dev"),
)
DEPLOY_TIMEOUTS = (("deploy.yml", "deploy", 60), ("destroy-dev.yml", "destroy", 120))
RUN_EXPRESSION = re.compile(r"\$\{\{\s*(?:secrets|vars)\.[^}]*\}\}")
XTRACE = re.compile(r"\bset\s+(?:-[A-Za-z]+\s+)*(?:-[A-Za-z]*x[A-Za-z]*|-o\s+xtrace)\b|\bbash\s+-[A-Za-z]*x")

Check = Callable[["Files"], list[str]]


# --------------------------------------------------------------------------
# The files under test and the fixture patcher
# --------------------------------------------------------------------------


@dataclass
class Files:
    """The text of every file the checks read, keyed by repository-relative path."""

    texts: dict[str, str] = field(default_factory=dict)

    def paths(self, prefix: str, suffixes: tuple[str, ...]) -> list[str]:
        return sorted(p for p in self.texts if p.startswith(prefix) and p.endswith(suffixes))

    def workflow_paths(self) -> list[str]:
        return self.paths(f"{WORKFLOWS_DIR}/", (".yml", ".yaml"))

    def action_paths(self) -> list[str]:
        return [p for p in self.paths(f"{ACTIONS_DIR}/", ("action.yml", "action.yaml")) if p.count("/") == 3]

    def document(self, path: str) -> dict[Any, Any]:
        data = yaml.safe_load(self.texts[path])
        if not isinstance(data, dict):
            raise TypeError(f"{path} is not a mapping")
        return data

    def workflow(self, name: str) -> dict[Any, Any]:
        return self.document(f"{WORKFLOWS_DIR}/{name}")


def _hash_locked_paths(files: Files) -> list[str]:
    locks = files.paths("aws/scripts/locks/requirements-", (".txt",))
    return locks + [p for p in files.texts if p == f"{SCAN_DIR}/requirements-scan.txt"]


def load_files(repo_root: Path) -> Files:
    """Read the workflows, the local actions, the generated scan files and the hash-locked requirement files."""
    wanted: list[Path] = []
    wanted += sorted((repo_root / WORKFLOWS_DIR).glob("*.y*ml"))
    wanted += sorted((repo_root / ACTIONS_DIR).glob("*/action.y*ml"))
    wanted += sorted(p for p in (repo_root / SCAN_DIR).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    wanted += sorted((repo_root / "aws/scripts/locks").glob("requirements-*.txt"))
    return Files({p.relative_to(repo_root).as_posix(): p.read_bytes().decode("utf-8") for p in wanted})


def apply_fixture(files: Files, fixture: dict[str, Any]) -> Files:
    """Copy the files and plant the defects of one fixture file: replace, add or delete."""
    texts = dict(files.texts)
    for edit in fixture["edits"]:
        path = edit["file"]
        if edit["op"] == "replace":
            if edit["old"] not in texts[path]:
                raise ValueError(f"fixture text not found in {path}: {edit['old']!r}")
            texts[path] = texts[path].replace(edit["old"], edit["new"])
        elif edit["op"] == "add":
            texts[path] = edit["text"]
        elif edit["op"] == "delete":
            del texts[path]
        else:
            raise ValueError(f"unknown operation {edit['op']}")
    return Files(texts)


def run_planted(files: Files, fixtures_dir: Path, module: str, name: str, check: Check) -> list[str]:
    fixture = json.loads((fixtures_dir / module / f"{name}.json").read_text(encoding="utf-8"))
    return check(apply_fixture(files, fixture))


# --------------------------------------------------------------------------
# Small helpers shared by the checks
# --------------------------------------------------------------------------


def walk(node: Any) -> Iterator[tuple[str, Any]]:
    """Every (key, value) pair of a parsed document, depth first."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield str(key), value
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def triggers(workflow: dict[Any, Any]) -> dict[str, Any]:
    """The ``on`` mapping (YAML 1.1 reads the bare key ``on`` as the boolean True)."""
    value = workflow.get("on", workflow.get(True))
    return value if isinstance(value, dict) else {}


def trigger_names(workflow: dict[Any, Any]) -> set[str]:
    """The event names of ``on``, whether it is written as a mapping, a list or a single name."""
    value = workflow.get("on", workflow.get(True))
    if isinstance(value, dict):
        return {str(key) for key in value}
    return {str(value)} if isinstance(value, str) else {str(item) for item in value or []}


def jobs(workflow: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return dict(workflow.get("jobs") or {})


def logical_lines(script: str) -> list[str]:
    """The shell lines of a run block: comment lines dropped, backslash continuations joined."""
    lines = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
    return re.sub(r"\\\n", " ", "\n".join(lines)).splitlines()


def run_blocks(files: Files) -> Iterator[tuple[str, str]]:
    for path in files.workflow_paths() + files.action_paths():
        for key, value in walk(files.document(path)):
            if key == "run" and isinstance(value, str):
                yield path, value


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def check_action_pins(files: Files) -> list[str]:
    """Every external action and reusable workflow is pinned by the full 40-character commit SHA."""
    problems = []
    for path in files.workflow_paths() + files.action_paths():
        for key, value in walk(files.document(path)):
            if key != "uses" or not isinstance(value, str) or value.startswith("./"):
                continue
            if not FULL_SHA.match(value):
                problems.append(f"{path}: {value!r} is not pinned by a full commit SHA")
    return problems


def scan_digest(files: Files) -> str:
    """SHA-256 over the generated scan workflow and every file under .github/security-scan (path and content)."""
    digest = hashlib.sha256()
    for path in sorted(p for p in files.texts if p == SCAN_WORKFLOW or p.startswith(f"{SCAN_DIR}/")):
        digest.update(path.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(files.texts[path].encode("utf-8")).digest())
    return digest.hexdigest()


def check_scan_digest(files: Files) -> list[str]:
    actual = scan_digest(files)
    if actual == PINNED_DIGEST:
        return []
    return [
        f"generated security-scan files have digest {actual}, pinned {PINNED_DIGEST}: regenerate from the rules "
        "repository (never edit by hand) and update PINNED_DIGEST in the same change"
    ]


def _is_allowed_pair(args: list[str], index: int) -> bool:
    """An unhashed requirement file of the allow-list, or an editable install of one of the repository's packages."""
    if index + 1 >= len(args):
        return False
    flag, value = args[index], args[index + 1]
    return (flag == "-r" and value in UNHASHED_REQUIREMENT_FILES) or (flag == "-e" and value in EDITABLE_PATHS)


def _pip_problem(command: str, files: Files) -> str | None:
    """Why one pip install command is not allowed, or None."""
    try:
        args = shlex.split(command, comments=True)
    except ValueError:
        return "cannot parse the command"
    if "--require-hashes" in args:
        for flag, value in zip(args, args[1:], strict=False):
            if flag == "-r" and not value.startswith(RUNTIME_LOCK_PREFIX) and value not in files.texts:
                return f"hash-locked file {value} not found"
        return None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in HARMLESS_PIP_OPTIONS:
            index += 1
        elif _is_allowed_pair(args, index):
            index += 2
        else:
            return f"{arg!r} is installed without --require-hashes"
    return None


def check_pip_hashes(files: Files) -> list[str]:
    """Every tool install uses --require-hashes with a lock file; only the project's own dev sets are exempt."""
    problems = []
    for path, script in run_blocks(files):
        for line in logical_lines(script):
            for match in PIP_INSTALL.finditer(line):
                command = match.group(1).strip()
                if reason := _pip_problem(command, files):
                    problems.append(f"{path}: pip install {command}: {reason}")
    return problems


def check_lock_hashes(files: Files) -> list[str]:
    """Every requirement of a hash-locked file carries at least one sha256 hash."""
    problems = []
    for path in _hash_locked_paths(files):
        for line in logical_lines(files.texts[path]):
            stripped = line.strip()
            if stripped and not stripped.startswith("-") and not HASH_OPTION.search(stripped):
                problems.append(f"{path}: {stripped.split()[0]} has no hash")
    return problems


def check_ci_gates(files: Files) -> list[str]:
    """Every job of the CI workflows runs behind the RUN_CI_ON_GITHUB gate; the custom rules scan keeps its own."""
    problems = []
    for name in CI_WORKFLOWS:
        for job, body in jobs(files.workflow(name)).items():
            if body.get("if") != CI_GATE:
                problems.append(f"{name}: job {job} does not use the gate {CI_GATE!r}")
    for job, body in jobs(files.workflow("custom-rules-scan.yml")).items():
        condition = " ".join(str(body.get("if", "")).split())
        if condition != CUSTOM_RULES_GATE:
            problems.append(f"custom-rules-scan.yml: job {job} does not use the gate {CUSTOM_RULES_GATE!r}")
    return problems


def _permission_values(node: Any) -> list[str]:
    return [str(v) for v in node.values()] if isinstance(node, dict) else [str(node)]


def check_permissions(files: Files) -> list[str]:
    """Top-level permissions are exactly contents: read, and no job widens them."""
    problems = []
    for name in CI_WORKFLOWS + SCAN_WORKFLOWS:
        workflow = files.workflow(name)
        if workflow.get("permissions") != {"contents": "read"}:
            problems.append(
                f"{name}: top-level permissions are {workflow.get('permissions')!r}, expected contents: read"
            )
        for job, body in jobs(workflow).items():
            if "permissions" in body and any(
                v not in ("read", "none") for v in _permission_values(body["permissions"])
            ):
                problems.append(f"{name}: job {job} widens permissions to {body['permissions']!r}")
    return problems


def check_concurrency(files: Files) -> list[str]:
    problems = []
    for name, (group, cancel) in BASELINE_CONCURRENCY.items():
        found = files.workflow(name).get("concurrency")
        if not isinstance(found, dict):
            problems.append(f"{name}: no concurrency block")
        elif found.get("group") != group or found.get("cancel-in-progress") != cancel:
            problems.append(
                f"{name}: concurrency is {found!r}, expected group {group!r} and cancel-in-progress {cancel!r}"
            )
    return problems


def check_timeouts(files: Files) -> list[str]:
    """Every job that runs steps has an integer timeout of at most the longest baseline job."""
    problems = []
    for name in CI_WORKFLOWS + SCAN_WORKFLOWS:
        for job, body in jobs(files.workflow(name)).items():
            if "uses" in body:
                continue
            timeout = body.get("timeout-minutes")
            if not isinstance(timeout, int) or isinstance(timeout, bool) or not 0 < timeout <= MAX_TIMEOUT_MINUTES:
                problems.append(f"{name}: job {job} has timeout-minutes {timeout!r}, expected 1-{MAX_TIMEOUT_MINUTES}")
    return problems


def check_checkout_credentials(files: Files) -> list[str]:
    """Every checkout step sets persist-credentials: false (the token is not left on disk for later steps)."""
    problems = []
    for path in files.workflow_paths() + files.action_paths():
        document = files.document(path)
        for key, steps in walk(document):
            if key != "steps" or not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict) or not str(step.get("uses", "")).startswith("actions/checkout@"):
                    continue
                if (step.get("with") or {}).get("persist-credentials") is not False:
                    problems.append(f"{path}: checkout step {step.get('name', '?')!r} lacks persist-credentials: false")
    return problems


def check_triggers(files: Files) -> list[str]:
    """The CI workflows run only on the baseline triggers (no push trigger; the callers arrive with the deploy)."""
    problems = []
    for name, expected in BASELINE_TRIGGERS.items():
        found = triggers(files.workflow(name))
        if found != expected:
            problems.append(f"{name}: triggers are {found!r}, expected {expected!r}")
    return problems


# --------------------------------------------------------------------------
# Deploy and destroy workflows
# --------------------------------------------------------------------------


def normalized(text: Any) -> str:
    """A string with every run of whitespace collapsed to one space (YAML folding and indentation do not matter)."""
    return " ".join(str(text).split())


def named_step(job: dict[str, Any], name: str) -> dict[str, Any] | None:
    return next((step for step in job.get("steps") or [] if step.get("name") == name), None)


def step_names(job: dict[str, Any]) -> list[str]:
    return [str(step.get("name", "")) for step in job.get("steps") or []]


def missing_fragments(text: Any, fragments: tuple[str, ...], label: str) -> list[str]:
    """One violation per fragment that the whitespace-normalized text does not contain."""
    flat = normalized(text)
    return [f"{label}: lacks {fragment!r}" for fragment in fragments if fragment not in flat]


def without_descriptions(node: Any) -> Any:
    """A copy of a parsed document without the ``description`` keys of the dispatch inputs."""
    if isinstance(node, dict):
        return {k: without_descriptions(v) for k, v in node.items() if k != "description"}
    return node


def check_no_secrets_inherit(files: Files) -> list[str]:
    """No workflow passes every secret on: the six secrets travel by name (constitution, requirement 13.3)."""
    problems = []
    for path in files.workflow_paths():
        for key, value in walk(files.document(path)):
            if key == "secrets" and value == "inherit":
                problems.append(f"{path}: 'secrets: inherit' is not allowed")
    return problems


def check_callers_pass_secrets(files: Files) -> list[str]:
    """Each caller of deploy.yml passes the six secrets (three deploy, three Cognito) by name and nothing else."""
    problems = []
    for name in CALLERS:
        job = jobs(files.workflow(name)).get("deploy", {})
        if job.get("uses") != REUSABLE_DEPLOY:
            problems.append(f"{name}: job deploy does not call {REUSABLE_DEPLOY}")
        passed = job.get("secrets")
        if not isinstance(passed, dict):
            problems.append(f"{name}: job deploy passes secrets as {passed!r}, expected the six names")
            continue
        for secret in DEPLOY_SECRETS:
            if secret not in passed:
                problems.append(f"{name}: the caller omits {secret}")
            elif passed[secret] != f"${{{{ secrets.{secret} }}}}":
                problems.append(f"{name}: {secret} is {passed[secret]!r}, expected the secret of the same name")
        for extra in sorted(set(passed) - set(DEPLOY_SECRETS)):
            problems.append(f"{name}: the caller passes {extra}, which deploy.yml does not declare")
    return problems


def check_reusable_secrets_required(files: Files) -> list[str]:
    """deploy.yml declares the six secrets in on.workflow_call.secrets, each ``required: true``."""
    declared = (triggers(files.workflow("deploy.yml")).get("workflow_call") or {}).get("secrets") or {}
    problems = []
    for secret in DEPLOY_SECRETS:
        if secret not in declared:
            problems.append(f"deploy.yml: secret {secret} is not declared")
        elif (declared[secret] or {}).get("required") is not True:
            problems.append(f"deploy.yml: secret {secret} is not required: true")
    for extra in sorted(set(declared) - set(DEPLOY_SECRETS)):
        problems.append(f"deploy.yml: secret {extra} is declared but is not one of the six")
    return problems


def check_cognito_from_secrets(files: Files) -> list[str]:
    """The three Cognito values come from ``secrets.*`` in the two deploy.yml steps that read them; no ``vars.*``."""
    problems = []
    job = jobs(files.workflow("deploy.yml"))["deploy"]
    for step_name in COGNITO_STEPS:
        step = named_step(job, step_name)
        if step is None:
            problems.append(f"deploy.yml: step {step_name!r} is missing")
            continue
        env = step.get("env") or {}
        for name in COGNITO_SECRETS:
            expected = f"${{{{ secrets.{name} }}}}"
            if env.get(name) != expected:
                problems.append(
                    f"deploy.yml: step {step_name!r} env {name} is {env.get(name)!r}, expected {expected!r}"
                )
    validation = named_step(job, COGNITO_STEPS[0]) or {}
    script = normalized(validation.get("run"))
    if "Secret '$name' is not set" not in script or "Variable '" in script:
        problems.append("deploy.yml: the Cognito validation error does not say 'Secret'")
    for path in files.workflow_paths() + files.action_paths():
        if COGNITO_VARIABLE.search(files.texts[path]):
            problems.append(f"{Path(path).name}: a Cognito value is read from a variable")
    return problems


def check_prod_gate_wording(files: Files) -> list[str]:
    """No workflow or action promises an approval or reviewers; deploy.yml names the compensating gates."""
    problems = []
    for path in files.workflow_paths() + files.action_paths():
        for match in APPROVAL_PROMISE.finditer(files.texts[path]):
            problems.append(f"{Path(path).name}: promises {match.group(0)!r}")
    comments = normalized(re.sub(r"^\s*#\s?", "", files.texts[f"{WORKFLOWS_DIR}/deploy.yml"], flags=re.MULTILINE))
    problems += [
        f"deploy.yml: comment lacks {fragment!r}" for fragment in COMPENSATING_GATES if fragment not in comments
    ]
    return problems


def check_front_checks_wiring(files: Files) -> list[str]:
    """The front checks refuse an empty ROLE_ARN, AWS_ACCOUNT_ID and SUPPORT_EMAIL before the credentials step."""
    action_path = f"{ACTIONS_DIR}/front-checks/action.yml"
    steps = files.document(action_path)["runs"]["steps"]
    names = [str(step.get("name", "")) for step in steps]
    check = next((s for s in steps if s.get("name") == "Validate environment configuration"), None)
    if check is None or "Configure AWS Credentials" not in names:
        return [f"{action_path}: the configuration check or the credentials step is missing"]
    problems = []
    if names.index("Validate environment configuration") > names.index("Configure AWS Credentials"):
        problems.append(f"{action_path}: the configuration check runs after the credentials step")
    env = check.get("env") or {}
    for key, expected in FRONT_CHECK_ENV.items():
        if env.get(key) != expected:
            problems.append(f"{action_path}: env {key} is {env.get(key)!r}, expected {expected!r}")
    problems += missing_fragments(check.get("run"), FRONT_CHECK_FRAGMENTS, f"{action_path}: configuration check")
    credentials: dict[str, Any] = next((s for s in steps if s.get("name") == "Configure AWS Credentials"), {})
    if (credentials.get("with") or {}).get("mask-aws-account-id") != "true":
        problems.append(f"{action_path}: the credentials step does not set mask-aws-account-id to 'true'")
    for name, step_job in (("deploy.yml", "deploy"), ("destroy-dev.yml", "destroy")):
        step = named_step(jobs(files.workflow(name))[step_job], "Front checks") or {}
        given = step.get("with") or {}
        wanted = {"role-arn": "${{ secrets.ROLE_ARN }}", "account-id": "${{ secrets.AWS_ACCOUNT_ID }}"}
        if name == "deploy.yml":
            wanted["support-email-set"] = "${{ secrets.SUPPORT_EMAIL != '' }}"
        for key, expected in wanted.items():
            if given.get(key) != expected:
                problems.append(f"{name}: front checks input {key} is {given.get(key)!r}, expected {expected!r}")
    return problems


def check_e2e_tests_step(files: Files) -> list[str]:
    """The docs job calls the CI script, which runs the offline tests of the authenticated e2e driver."""
    job = jobs(files.workflow("ci.yml")).get("docs", {})
    if not any(DOCS_CALL in str(step.get("run", "")) for step in job.get("steps", [])):
        return [f"ci.yml: job docs does not run {DOCS_CALL!r}"]
    return []


def check_deploy_triggers(files: Files) -> list[str]:
    """Triggers, dispatch inputs and the modes each workflow accepts from a person."""
    problems = []
    for name, expected in DEPLOY_TRIGGERS.items():
        found = without_descriptions(triggers(files.workflow(name)))
        if found != expected:
            problems.append(f"{name}: triggers are {found!r}, expected {expected!r}")
    found_reusable = set(triggers(files.workflow("deploy.yml")))
    if found_reusable != {"workflow_call"}:
        problems.append(f"deploy.yml: triggers are {sorted(found_reusable)!r}, expected only workflow_call")
    return problems


def check_deploy_gates(files: Files) -> list[str]:
    """Callers run ci first and deploy only behind their push variable, RUN_CI_ON_GITHUB and their branch."""
    problems = []
    for name, (environment, mode) in CALLERS.items():
        caller_jobs = jobs(files.workflow(name))
        if set(caller_jobs) != {"ci", "deploy"}:
            problems.append(f"{name}: jobs are {sorted(caller_jobs)}, expected ci and deploy")
            continue
        for job in ("ci", "deploy"):
            if normalized(caller_jobs[job].get("if")) != normalized(DEPLOY_GATES[name]):
                problems.append(f"{name}: job {job} does not use the gate {DEPLOY_GATES[name]!r}")
        if caller_jobs["ci"].get("uses") != "./.github/workflows/ci.yml":
            problems.append(f"{name}: job ci does not call ci.yml")
        if caller_jobs["deploy"].get("needs") != "ci":
            problems.append(f"{name}: job deploy does not need ci")
        given = caller_jobs["deploy"].get("with") or {}
        if given.get("environment") != environment:
            problems.append(f"{name}: environment is {given.get('environment')!r}, expected {environment!r}")
        if given.get("mode") != mode:
            problems.append(f"{name}: mode is {given.get('mode')!r}, expected {mode!r}")
    return problems


def check_iac_tool_rejection(files: Files) -> list[str]:
    """IAC_TOOL is refused before checkout without printing it; terraform is for dev only."""
    deploy_job = jobs(files.workflow("deploy.yml"))["deploy"]
    destroy_job = jobs(files.workflow("destroy-dev.yml"))["destroy"]
    problems = []
    names = step_names(deploy_job)
    if names[:2] != [BRANCH_STEP, IAC_TOOL_STEP]:
        problems.append(
            f"deploy.yml: the first steps must be {BRANCH_STEP!r} and {IAC_TOOL_STEP!r}, before the checkout"
        )
    if step_names(destroy_job)[:1] != [IAC_TOOL_STEP]:
        problems.append(f"destroy-dev.yml: the first step must be {IAC_TOOL_STEP!r}")
    for name, job, accepted in (
        ("deploy.yml", deploy_job, 'case "$IAC_TOOL:$TARGET" in cloudformation:* | terraform:dev) ;;'),
        ("destroy-dev.yml", destroy_job, 'case "$IAC_TOOL" in cloudformation | terraform) ;;'),
    ):
        if (job.get("env") or {}).get("IAC_TOOL") != IAC_TOOL_EXPRESSION:
            problems.append(f"{name}: job env IAC_TOOL is {(job.get('env') or {}).get('IAC_TOOL')!r}")
        step = named_step(job, IAC_TOOL_STEP) or {}
        problems += missing_fragments(step.get("run"), (accepted, "exit 1"), f"{name}: IAC_TOOL rejection")
        if re.search(r"(echo|printf)[^\n]*\$\{?IAC_TOOL", str(step.get("run"))):
            problems.append(f"{name}: the IAC_TOOL rejection prints the value")
    return problems


def check_deploy_branch_step(files: Files) -> list[str]:
    """deploy.yml refuses a wrong branch as its first step; destroy-dev.yml runs on develop only."""
    deploy_job = jobs(files.workflow("deploy.yml"))["deploy"]
    problems = []
    steps = deploy_job.get("steps") or []
    step = named_step(deploy_job, BRANCH_STEP) or {}
    if not steps or steps[0].get("name") != BRANCH_STEP:
        problems.append(f"deploy.yml: the first step must be {BRANCH_STEP!r}")
    if step.get("if") is not None:
        problems.append(f"deploy.yml: the branch step is conditional ({step.get('if')!r})")
    env = step.get("env") or {}
    for key, expected in {"TARGET": "${{ inputs.environment }}", "REF": "${{ github.ref }}"}.items():
        if env.get(key) != expected:
            problems.append(f"deploy.yml: branch step env {key} is {env.get(key)!r}, expected {expected!r}")
    problems += missing_fragments(step.get("run"), BRANCH_FRAGMENTS, "deploy.yml: branch step")
    destroy_gate = jobs(files.workflow("destroy-dev.yml")).get("destroy", {}).get("if")
    if normalized(destroy_gate) != DESTROY_JOB_GATE:
        problems.append(f"destroy-dev.yml: job destroy runs when {destroy_gate!r}, expected {DESTROY_JOB_GATE!r}")
    return problems


def check_deploy_modes(files: Files) -> list[str]:
    """Where each mode is allowed: review-only for dev only, prod only through deploy, evidence refused for callers."""
    workflow = files.workflow("deploy.yml")
    deploy_job = jobs(workflow)["deploy"]
    declared = (triggers(workflow).get("workflow_call") or {}).get("inputs") or {}
    problems = []
    if (declared.get("mode") or {}).get("default") != "deploy":
        problems.append("deploy.yml: input mode does not default to deploy")
    if deploy_job.get("environment") != "${{ inputs.environment }}":
        problems.append(f"deploy.yml: environment is {deploy_job.get('environment')!r}")
    step = named_step(deploy_job, "Validate the mode") or {}
    env = step.get("env") or {}
    for key, expected in {"TARGET": "${{ inputs.environment }}", "MODE": "${{ inputs.mode }}"}.items():
        if env.get(key) != expected:
            problems.append(f"deploy.yml: mode check env {key} is {env.get(key)!r}")
    problems += missing_fragments(step.get("run"), MODE_FRAGMENTS, "deploy.yml: mode check")
    rehearsal = named_step(deploy_job, "Require the nested policy rehearsal") or {}
    if rehearsal.get("if") != "${{ inputs.environment == 'prod' }}":
        problems.append(f"deploy.yml: the rehearsal gate runs {rehearsal.get('if')!r}, expected prod only")
    if (rehearsal.get("env") or {}).get("REHEARSAL") != "${{ vars.PROD_NESTED_POLICY_REHEARSAL }}":
        problems.append("deploy.yml: the rehearsal gate does not read PROD_NESTED_POLICY_REHEARSAL")
    problems += missing_fragments(rehearsal.get("run"), ('[ "$REHEARSAL" != "passed" ]', "exit 1"), "rehearsal gate")
    return problems


def check_destroy_guards(files: Files) -> list[str]:
    """Destroy: dev only, develop only, plan by default, typed repository name, post check only after a destroy."""
    workflow = files.workflow("destroy-dev.yml")
    job = jobs(workflow).get("destroy", {})
    problems = []
    if job.get("environment") != "dev":
        problems.append(f"destroy-dev.yml: environment is {job.get('environment')!r}, expected dev")
    request = named_step(job, "Validate the request") or {}
    for key, expected in {
        "MODE": "${{ inputs.mode }}",
        "CONFIRM": "${{ inputs.confirm }}",
        "REPO_NAME": "${{ github.event.repository.name }}",
    }.items():
        if (request.get("env") or {}).get(key) != expected:
            problems.append(f"destroy-dev.yml: request check env {key} is {(request.get('env') or {}).get(key)!r}")
    problems += missing_fragments(request.get("run"), DESTROY_FRAGMENTS, "destroy-dev.yml: request check")
    names = step_names(job)
    if "Validate the request" not in names or names.index("Validate the request") > names.index("Front checks"):
        problems.append("destroy-dev.yml: the request check must run before the front checks (before any credential)")
    run = named_step(job, "Plan or destroy (cfn_destroy.py)") or {}
    if (run.get("env") or {}).get("CONFIRM_REPOSITORY") != "${{ inputs.confirm }}":
        problems.append("destroy-dev.yml: cfn_destroy.py does not receive the typed confirmation")
    if '--mode "$MODE"' not in str(run.get("run")):
        problems.append("destroy-dev.yml: cfn_destroy.py is not called with the selected mode")
    after = named_step(job, "Verify nothing is left behind (post_destroy_check.py)") or {}
    if after.get("if") != "${{ inputs.mode == 'destroy' }}":
        problems.append(f"destroy-dev.yml: the leftover check runs when {after.get('if')!r}")
    return problems


def check_id_token_scope(files: Files) -> list[str]:
    """``id-token: write`` only on the jobs that reach AWS (and on the callers that must hand it to deploy.yml)."""
    problems = []
    for path in files.workflow_paths():
        name = Path(path).name
        workflow = files.document(path)
        if "id-token" in _permission_scopes(workflow.get("permissions")):
            problems.append(f"{name}: id-token is set at the top level")
        for job, body in jobs(workflow).items():
            scopes = _permission_scopes(body.get("permissions"))
            granted = scopes.get("id-token") == "write"
            if granted and (name, job) not in ID_TOKEN_JOBS:
                problems.append(f"{name}: job {job} has id-token: write")
            if not granted and (name, job) in ID_TOKEN_JOBS:
                problems.append(f"{name}: job {job} lacks id-token: write")
            if granted and set(scopes) != {"id-token", "contents"}:
                problems.append(f"{name}: job {job} grants {sorted(scopes)}, expected id-token and contents only")
    return problems


def _permission_scopes(node: Any) -> dict[str, str]:
    return {str(k): str(v) for k, v in node.items()} if isinstance(node, dict) else {}


def check_deploy_concurrency(files: Files) -> list[str]:
    """One change at a time per environment: deploy and destroy share the group and never cancel a running job."""
    problems = []
    for name, job, group in DEPLOY_CONCURRENCY:
        found = jobs(files.workflow(name)).get(job, {}).get("concurrency")
        if found != {"group": group, "cancel-in-progress": False}:
            problems.append(f"{name}: job {job} concurrency is {found!r}, expected group {group!r} without cancelling")
    return problems


def check_deploy_timeouts(files: Files) -> list[str]:
    problems = []
    for name, job, minutes in DEPLOY_TIMEOUTS:
        found = jobs(files.workflow(name)).get(job, {}).get("timeout-minutes")
        if found != minutes or isinstance(found, bool):
            problems.append(f"{name}: job {job} has timeout-minutes {found!r}, expected {minutes}")
    return problems


def check_no_secret_expressions_in_run(files: Files) -> list[str]:
    """A ``secrets.*`` or ``vars.*`` expression inside ``run:`` is pasted into the script text; use ``env:``."""
    problems = []
    for path, script in run_blocks(files):
        for match in RUN_EXPRESSION.finditer(script):
            problems.append(f"{path}: run block expands {match.group(0)}")
    return problems


def check_no_xtrace(files: Files) -> list[str]:
    """``set -x`` (or ``-o xtrace``, ``bash -x``) would print every expanded value to a public log."""
    problems = []
    for path, script in run_blocks(files):
        for line in logical_lines(script):
            if XTRACE.search(line):
                problems.append(f"{path}: shell tracing in {line.strip()!r}")
    for path in files.workflow_paths() + files.action_paths():
        for key, value in walk(files.document(path)):
            if key == "shell" and XTRACE.search(str(value)):
                problems.append(f"{path}: shell option {value!r} enables tracing")
    return problems


def check_no_pull_request_target(files: Files) -> list[str]:
    """No workflow runs on ``pull_request_target`` (a fork would run with the base repository's secrets)."""
    problems = []
    for path in files.workflow_paths():
        workflow = files.document(path)
        if "pull_request_target" in trigger_names(workflow) or any(
            key == "pull_request_target" for key, _ in walk(workflow)
        ):
            problems.append(f"{Path(path).name}: uses pull_request_target")
    return problems


# --------------------------------------------------------------------------
# Fixtures and tests
# --------------------------------------------------------------------------

CASES: dict[str, dict[str, tuple[Check, tuple[str, ...]]]] = {
    "pins": {
        "action_tag": (check_action_pins, ("ci.yml", "'actions/checkout@v7'")),
        "action_short_sha": (check_action_pins, ("aws-ci.yml", "actions/checkout@3d3c42e'")),
        "local_action_tag": (check_action_pins, ("front-checks/action.yml", "@v4.3.1")),
        "reusable_workflow_branch": (check_action_pins, ("ci.yml", "azure-ci.yml@main")),
    },
    "digest": {
        "workflow_edited": (check_scan_digest, ("regenerate",)),
        "helper_edited": (check_scan_digest, ("regenerate",)),
        "file_added": (check_scan_digest, ("regenerate",)),
        "file_removed": (check_scan_digest, ("regenerate",)),
    },
    "hashes": {
        "lock_without_flag": (check_pip_hashes, ("requirements-sam.txt", "without --require-hashes")),
        "bare_package": (check_pip_hashes, ("deploy.yml", "'cfn-lint' is installed without --require-hashes")),
        "scan_tools_without_flag": (check_pip_hashes, ("security-scan.yml", "requirements-scan.txt")),
        "action_installs_package": (check_pip_hashes, ("front-checks/action.yml", "'boto3'")),
        "chained_install": (check_pip_hashes, ("'checkov'",)),
        "versioned_pip_binary": (check_pip_hashes, ("'cfn-lint' is installed without --require-hashes",)),
        "uv_pip_install": (check_pip_hashes, ("'cfn-lint' is installed without --require-hashes",)),
        "uv_tool_install": (check_pip_hashes, ("'cfn-lint' is installed without --require-hashes",)),
        "bash_c_install": (check_pip_hashes, ("cannot parse the command",)),
        "unbalanced_quote": (check_pip_hashes, ("cannot parse the command",)),
        "lock_file_missing": (check_pip_hashes, ("requirements-sam.txt not found",)),
        "lock_entry_without_hash": (check_lock_hashes, ("requirements-extra.txt: left-pad==1.0.0 has no hash",)),
    },
    "gates": {
        "gate_removed": (check_ci_gates, ("azure-ci.yml: job placeholder",)),
        "gate_inverted": (check_ci_gates, ("aws-ci.yml: job python",)),
        "gate_without_dispatch": (check_ci_gates, ("aws-ci.yml: job scripts",)),
        "custom_rules_gate_removed": (check_ci_gates, ("custom-rules-scan.yml: job",)),
        "custom_rules_dependabot_not_skipped": (check_ci_gates, ("custom-rules-scan.yml: job",)),
        "custom_rules_forks_not_skipped": (check_ci_gates, ("custom-rules-scan.yml: job",)),
        "custom_rules_or_instead_of_and": (check_ci_gates, ("custom-rules-scan.yml: job",)),
    },
    "permissions": {
        "permissions_removed": (check_permissions, ("azure-ci.yml: top-level permissions are None",)),
        "write_scope": (check_permissions, ("ci.yml: top-level permissions",)),
        "job_id_token": (check_permissions, ("aws-ci.yml: job scripts widens permissions",)),
    },
    "concurrency": {
        "concurrency_removed": (check_concurrency, ("aws-ci.yml: no concurrency block",)),
        "cancel_changed": (check_concurrency, ("aws-ci.yml: concurrency is",)),
        "group_changed": (check_concurrency, ("ci.yml: concurrency is",)),
        "scan_concurrency_removed": (check_concurrency, ("security-scan.yml: no concurrency block",)),
    },
    "timeouts": {
        "timeout_removed": (check_timeouts, ("azure-ci.yml: job placeholder has timeout-minutes None",)),
        "timeout_too_long": (check_timeouts, ("aws-ci.yml: job python has timeout-minutes 360",)),
        "scan_timeout_removed": (check_timeouts, ("security-scan.yml: job drift",)),
    },
    "triggers": {
        "push_trigger_on_ci": (check_triggers, ("ci.yml: triggers are",)),
        "own_trigger_on_aws_ci": (check_triggers, ("aws-ci.yml: triggers are",)),
        "branch_removed": (check_triggers, ("ci.yml: triggers are",)),
        "pull_request_target_on_custom_rules": (check_triggers, ("custom-rules-scan.yml: triggers are",)),
        "custom_rules_push_removed": (check_triggers, ("custom-rules-scan.yml: triggers are",)),
    },
    "checkout": {
        "credentials_persisted": (check_checkout_credentials, ("custom-rules-scan.yml: checkout step",)),
        "credentials_flag_true": (check_checkout_credentials, ("ci.yml: checkout step",)),
    },
    "secrets": {
        "inherit_on_dev_caller": (check_no_secrets_inherit, ("deploy-dev.yml: 'secrets: inherit' is not allowed",)),
        "inherit_on_prod_caller": (check_no_secrets_inherit, ("deploy-prod.yml: 'secrets: inherit' is not allowed",)),
        "caller_omits_role_arn": (check_callers_pass_secrets, ("deploy-dev.yml: the caller omits ROLE_ARN",)),
        "caller_omits_account_id": (check_callers_pass_secrets, ("deploy-prod.yml: the caller omits AWS_ACCOUNT_ID",)),
        "caller_omits_support_email": (check_callers_pass_secrets, ("deploy-dev.yml: the caller omits SUPPORT_EMAIL",)),
        "caller_passes_wrong_secret": (check_callers_pass_secrets, ("deploy-prod.yml: SUPPORT_EMAIL is",)),
        "caller_passes_extra_secret": (check_callers_pass_secrets, ("deploy-dev.yml: the caller passes SCAN_TOKEN",)),
        "caller_calls_other_workflow": (check_callers_pass_secrets, ("deploy-prod.yml: job deploy does not call",)),
        "role_arn_not_required": (
            check_reusable_secrets_required,
            ("deploy.yml: secret ROLE_ARN is not required: true",),
        ),
        "account_id_not_required": (
            check_reusable_secrets_required,
            ("deploy.yml: secret AWS_ACCOUNT_ID is not required: true",),
        ),
        "support_email_not_required": (
            check_reusable_secrets_required,
            ("deploy.yml: secret SUPPORT_EMAIL is not required: true",),
        ),
        "support_email_not_declared": (
            check_reusable_secrets_required,
            ("deploy.yml: secret SUPPORT_EMAIL is not declared",),
        ),
        "undeclared_extra_secret": (check_reusable_secrets_required, ("deploy.yml: secret SCAN_TOKEN is declared",)),
        "cognito_pool_not_required": (
            check_reusable_secrets_required,
            ("deploy.yml: secret COGNITO_USER_POOL_ID is not required: true",),
        ),
        "cognito_app_not_required": (
            check_reusable_secrets_required,
            ("deploy.yml: secret COGNITO_APP_CLIENT_ID is not required: true",),
        ),
        "cognito_public_not_required": (
            check_reusable_secrets_required,
            ("deploy.yml: secret COGNITO_PUBLIC_APP_CLIENT_ID is not required: true",),
        ),
        "cognito_pool_not_declared": (
            check_reusable_secrets_required,
            ("deploy.yml: secret COGNITO_USER_POOL_ID is not declared",),
        ),
        "cognito_app_not_declared": (
            check_reusable_secrets_required,
            ("deploy.yml: secret COGNITO_APP_CLIENT_ID is not declared",),
        ),
        "cognito_public_not_declared": (
            check_reusable_secrets_required,
            ("deploy.yml: secret COGNITO_PUBLIC_APP_CLIENT_ID is not declared",),
        ),
        "dev_caller_omits_cognito_pool": (
            check_callers_pass_secrets,
            ("deploy-dev.yml: the caller omits COGNITO_USER_POOL_ID",),
        ),
        "dev_caller_omits_cognito_app": (
            check_callers_pass_secrets,
            ("deploy-dev.yml: the caller omits COGNITO_APP_CLIENT_ID",),
        ),
        "dev_caller_omits_cognito_public": (
            check_callers_pass_secrets,
            ("deploy-dev.yml: the caller omits COGNITO_PUBLIC_APP_CLIENT_ID",),
        ),
        "prod_caller_omits_cognito_pool": (
            check_callers_pass_secrets,
            ("deploy-prod.yml: the caller omits COGNITO_USER_POOL_ID",),
        ),
        "prod_caller_omits_cognito_app": (
            check_callers_pass_secrets,
            ("deploy-prod.yml: the caller omits COGNITO_APP_CLIENT_ID",),
        ),
        "prod_caller_omits_cognito_public": (
            check_callers_pass_secrets,
            ("deploy-prod.yml: the caller omits COGNITO_PUBLIC_APP_CLIENT_ID",),
        ),
        "prod_caller_cognito_from_variable": (
            check_callers_pass_secrets,
            ("deploy-prod.yml: COGNITO_APP_CLIENT_ID is",),
        ),
    },
    "cognito_secrets": {
        "validate_step_reads_variable": (
            check_cognito_from_secrets,
            (
                "step 'Validate Cognito configuration' env COGNITO_USER_POOL_ID",
                "a Cognito value is read from a variable",
            ),
        ),
        "deploy_step_reads_variable": (
            check_cognito_from_secrets,
            (
                "step 'Deploy (cfn_deploy.py)' env COGNITO_PUBLIC_APP_CLIENT_ID",
                "a Cognito value is read from a variable",
            ),
        ),
        "deploy_step_drops_a_value": (
            check_cognito_from_secrets,
            ("step 'Deploy (cfn_deploy.py)' env COGNITO_APP_CLIENT_ID is None",),
        ),
        "error_text_says_variable": (
            check_cognito_from_secrets,
            ("the Cognito validation error does not say 'Secret'",),
        ),
        "variable_anywhere_else": (
            check_cognito_from_secrets,
            ("destroy-dev.yml: a Cognito value is read from a variable",),
        ),
    },
    "prod_gate_wording": {
        "manual_approval_promised": (check_prod_gate_wording, ("deploy.yml: promises 'manual approval'",)),
        "caller_mentions_approval": (check_prod_gate_wording, ("deploy-prod.yml: promises 'and the approval'",)),
        "compensating_gates_dropped": (
            check_prod_gate_wording,
            ("deploy.yml: comment lacks 'PROD_NESTED_POLICY_REHEARSAL and the OIDC subject'",),
        ),
    },
    "front_wiring": {
        "empty_flag_not_checked": (check_front_checks_wiring, ("configuration check: lacks",)),
        "support_email_check_off": (check_front_checks_wiring, ("configuration check: lacks",)),
        "role_flag_always_true": (check_front_checks_wiring, ("env ROLE_ARN_SET",)),
        "account_flag_from_other_input": (check_front_checks_wiring, ("env AWS_ACCOUNT_ID_SET",)),
        "mask_account_id_off": (check_front_checks_wiring, ("does not set mask-aws-account-id",)),
        "mask_account_id_removed": (check_front_checks_wiring, ("does not set mask-aws-account-id",)),
        "check_step_renamed": (
            check_front_checks_wiring,
            ("the configuration check or the credentials step is missing",),
        ),
        "deploy_omits_support_email_flag": (check_front_checks_wiring, ("front checks input support-email-set",)),
        "deploy_flag_always_true": (check_front_checks_wiring, ("front checks input support-email-set",)),
        "destroy_account_from_vars": (check_front_checks_wiring, ("destroy-dev.yml: front checks input account-id",)),
    },
    "deploy_triggers": {
        "prod_gets_mode_input": (check_deploy_triggers, ("deploy-prod.yml: triggers are",)),
        "prod_push_from_develop": (check_deploy_triggers, ("deploy-prod.yml: triggers are",)),
        "dev_push_from_main": (check_deploy_triggers, ("deploy-dev.yml: triggers are",)),
        "dev_option_removed": (check_deploy_triggers, ("deploy-dev.yml: triggers are",)),
        "dev_option_added": (check_deploy_triggers, ("deploy-dev.yml: triggers are",)),
        "dev_default_review_only": (check_deploy_triggers, ("deploy-dev.yml: triggers are",)),
        "destroy_default_destroy": (check_deploy_triggers, ("destroy-dev.yml: triggers are",)),
        "destroy_on_push": (check_deploy_triggers, ("destroy-dev.yml: triggers are",)),
        "reusable_also_on_push": (check_deploy_triggers, ("deploy.yml: triggers are",)),
    },
    "deploy_gates": {
        "dev_ci_gate_inverted": (check_deploy_gates, ("deploy-dev.yml: job ci does not use the gate",)),
        "dev_deploy_gate_removed": (check_deploy_gates, ("deploy-dev.yml: job deploy does not use the gate",)),
        "prod_deploy_on_push_dropped": (check_deploy_gates, ("deploy-prod.yml: job deploy does not use the gate",)),
        "dev_run_ci_switch_dropped": (check_deploy_gates, ("deploy-dev.yml: job ci does not use the gate",)),
        "prod_push_gate_or": (check_deploy_gates, ("deploy-prod.yml: job deploy does not use the gate",)),
        "dev_deploy_without_needs": (check_deploy_gates, ("deploy-dev.yml: job deploy does not need ci",)),
        "dev_ci_branch_dropped": (check_deploy_gates, ("deploy-dev.yml: job ci does not use the gate",)),
        "dev_deploy_branch_dropped": (check_deploy_gates, ("deploy-dev.yml: job deploy does not use the gate",)),
        "dev_deploy_from_main": (check_deploy_gates, ("deploy-dev.yml: job deploy does not use the gate",)),
        "prod_ci_branch_dropped": (check_deploy_gates, ("deploy-prod.yml: job ci does not use the gate",)),
        "prod_deploy_from_develop": (check_deploy_gates, ("deploy-prod.yml: job deploy does not use the gate",)),
        "prod_uses_dev_variable": (check_deploy_gates, ("deploy-prod.yml: job ci does not use the gate",)),
        "dev_uses_prod_variable": (check_deploy_gates, ("deploy-dev.yml: job deploy does not use the gate",)),
        "dev_ci_job_calls_other": (check_deploy_gates, ("deploy-dev.yml: job ci does not call ci.yml",)),
        "prod_environment_dev": (check_deploy_gates, ("deploy-prod.yml: environment is 'dev'",)),
        "prod_mode_from_input": (check_deploy_gates, ("deploy-prod.yml: mode is",)),
        "prod_mode_evidence": (check_deploy_gates, ("deploy-prod.yml: mode is 'evidence'",)),
        "dev_mode_fixed": (check_deploy_gates, ("deploy-dev.yml: mode is 'deploy'",)),
        "extra_job_in_prod_caller": (check_deploy_gates, ("deploy-prod.yml: jobs are",)),
    },
    "iac_tool": {
        "step_before_rejection": (check_iac_tool_rejection, ("the first steps must be",)),
        "rejection_before_branch_step": (check_iac_tool_rejection, ("the first steps must be",)),
        "rejection_condition_changed": (check_iac_tool_rejection, ("IAC_TOOL rejection: lacks",)),
        "rejection_does_not_fail": (check_iac_tool_rejection, ("IAC_TOOL rejection: lacks 'exit 1'",)),
        "rejection_prints_value": (check_iac_tool_rejection, ("prints the value",)),
        "no_default_value": (check_iac_tool_rejection, ("job env IAC_TOOL",)),
        "destroy_accepts_any_value": (check_iac_tool_rejection, ("destroy-dev.yml: IAC_TOOL rejection: lacks",)),
    },
    "deploy_branch": {
        "branch_step_renamed": (check_deploy_branch_step, ("the first step must be",)),
        "branch_step_not_first": (check_deploy_branch_step, ("the first step must be",)),
        "branch_step_conditional": (check_deploy_branch_step, ("the branch step is conditional",)),
        "branch_env_constant": (check_deploy_branch_step, ("branch step env TARGET",)),
        "branch_ref_from_input": (check_deploy_branch_step, ("branch step env REF",)),
        "branch_prod_from_develop": (check_deploy_branch_step, ("branch step: lacks",)),
        "branch_step_does_not_fail": (check_deploy_branch_step, ("branch step: lacks",)),
        "branch_unknown_pair_accepted": (check_deploy_branch_step, ("branch step: lacks",)),
        "destroy_job_gate_removed": (check_deploy_branch_step, ("destroy-dev.yml: job destroy runs when None",)),
        "destroy_job_gate_main": (check_deploy_branch_step, ("destroy-dev.yml: job destroy runs when",)),
    },
    "deploy_modes": {
        "review_only_allowed_everywhere": (check_deploy_modes, ("mode check: lacks",)),
        "review_only_joins_deploy": (check_deploy_modes, ("mode check: lacks",)),
        "unknown_mode_accepted": (check_deploy_modes, ("mode check: lacks",)),
        "default_mode_review_only": (check_deploy_modes, ("does not default to deploy",)),
        "mode_env_constant": (check_deploy_modes, ("mode check env MODE",)),
        "environment_fixed": (check_deploy_modes, ("deploy.yml: environment is 'dev'",)),
        "rehearsal_gate_for_all": (check_deploy_modes, ("the rehearsal gate runs None",)),
        "rehearsal_condition_changed": (check_deploy_modes, ("rehearsal gate: lacks",)),
        "rehearsal_reads_other_variable": (check_deploy_modes, ("does not read PROD_NESTED_POLICY_REHEARSAL",)),
    },
    "destroy_guards": {
        "destroy_environment_prod": (check_destroy_guards, ("destroy-dev.yml: environment is 'prod'",)),
        "destroy_branch_changed": (check_destroy_guards, ("request check: lacks",)),
        "destroy_confirmation_not_compared": (check_destroy_guards, ("request check: lacks",)),
        "destroy_unknown_mode_accepted": (check_destroy_guards, ("request check: lacks",)),
        "request_check_renamed": (check_destroy_guards, ("must run before the front checks",)),
        "confirmation_not_forwarded": (check_destroy_guards, ("does not receive the typed confirmation",)),
        "script_mode_constant": (check_destroy_guards, ("not called with the selected mode",)),
        "leftover_check_always": (check_destroy_guards, ("the leftover check runs when None",)),
    },
    "id_token": {
        "ci_job_with_id_token": (check_id_token_scope, ("aws-ci.yml: job scripts has id-token: write",)),
        "top_level_id_token": (check_id_token_scope, ("deploy.yml: id-token is set at the top level",)),
        "deploy_job_without_id_token": (check_id_token_scope, ("deploy.yml: job deploy lacks id-token: write",)),
        "destroy_extra_scope": (check_id_token_scope, ("destroy-dev.yml: job destroy grants",)),
        "ci_caller_job_with_id_token": (check_id_token_scope, ("deploy-dev.yml: job ci has id-token: write",)),
        "prod_caller_without_id_token": (check_id_token_scope, ("deploy-prod.yml: job deploy lacks id-token: write",)),
        "scan_job_with_id_token": (check_id_token_scope, ("job",)),
    },
    "deploy_concurrency": {
        "deploy_group_changed": (check_deploy_concurrency, ("deploy.yml: job deploy concurrency",)),
        "deploy_cancels_running": (check_deploy_concurrency, ("deploy.yml: job deploy concurrency",)),
        "deploy_concurrency_removed": (check_deploy_concurrency, ("deploy.yml: job deploy concurrency is None",)),
        "destroy_own_group": (check_deploy_concurrency, ("destroy-dev.yml: job destroy concurrency",)),
        "destroy_cancels_running": (check_deploy_concurrency, ("destroy-dev.yml: job destroy concurrency",)),
    },
    "deploy_timeouts": {
        "deploy_timeout_removed": (check_deploy_timeouts, ("deploy.yml: job deploy has timeout-minutes None",)),
        "deploy_timeout_raised": (check_deploy_timeouts, ("deploy.yml: job deploy has timeout-minutes 360",)),
        "destroy_timeout_removed": (check_deploy_timeouts, ("destroy-dev.yml: job destroy has timeout-minutes None",)),
        "destroy_timeout_shortened": (check_deploy_timeouts, ("destroy-dev.yml: job destroy has timeout-minutes 30",)),
    },
    "run_expressions": {
        "cognito_secret_inside_run": (
            check_no_secret_expressions_in_run,
            ("deploy.yml: run block expands ${{ secrets.COGNITO_USER_POOL_ID }}",),
        ),
        "secret_inside_run": (
            check_no_secret_expressions_in_run,
            ("deploy.yml: run block expands ${{ secrets.SUPPORT_EMAIL }}",),
        ),
        "variable_inside_run": (
            check_no_secret_expressions_in_run,
            ("destroy-dev.yml: run block expands ${{ vars.AWS_REGION }}",),
        ),
        "variable_inside_action_run": (
            check_no_secret_expressions_in_run,
            ("front-checks/action.yml: run block expands",),
        ),
        "spaced_expression": (check_no_secret_expressions_in_run, ("deploy.yml: run block expands ${{secrets.X}}",)),
    },
    "xtrace": {
        "set_x_in_deploy": (check_no_xtrace, ("deploy.yml: shell tracing",)),
        "set_eux_in_action": (check_no_xtrace, ("front-checks/action.yml: shell tracing",)),
        "set_o_xtrace_in_destroy": (check_no_xtrace, ("destroy-dev.yml: shell tracing",)),
        "separate_flags": (check_no_xtrace, ("deploy.yml: shell tracing",)),
        "shell_option_x": (check_no_xtrace, ("shell option 'bash -x {0}'",)),
    },
    "e2e_tests": {
        "step_removed": (check_e2e_tests_step, ("does not run",)),
    },
    "pull_request_target": {
        "on_dev_caller": (check_no_pull_request_target, ("deploy-dev.yml: uses pull_request_target",)),
        "on_destroy": (check_no_pull_request_target, ("destroy-dev.yml: uses pull_request_target",)),
        "on_custom_rules": (check_no_pull_request_target, ("custom-rules-scan.yml: uses pull_request_target",)),
        "on_ci_list_form": (check_no_pull_request_target, ("ci.yml: uses pull_request_target",)),
    },
}
MODULES = tuple(CASES)
ALL_CASES = [(module, name) for module, cases in CASES.items() for name in cases]


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return Path(__file__).resolve().parent / "fixtures" / "workflows"


@pytest.fixture(scope="session")
def files(repo_root: Path) -> Files:
    return load_files(repo_root)


@pytest.mark.parametrize(
    "check",
    [
        check_action_pins,
        check_scan_digest,
        check_pip_hashes,
        check_lock_hashes,
        check_ci_gates,
        check_permissions,
        check_concurrency,
        check_timeouts,
        check_triggers,
        check_checkout_credentials,
        check_no_secrets_inherit,
        check_callers_pass_secrets,
        check_reusable_secrets_required,
        check_cognito_from_secrets,
        check_prod_gate_wording,
        check_front_checks_wiring,
        check_deploy_triggers,
        check_deploy_gates,
        check_deploy_branch_step,
        check_iac_tool_rejection,
        check_deploy_modes,
        check_destroy_guards,
        check_id_token_scope,
        check_deploy_concurrency,
        check_deploy_timeouts,
        check_no_secret_expressions_in_run,
        check_no_xtrace,
        check_no_pull_request_target,
        check_e2e_tests_step,
    ],
)
def test_real_files_pass(files: Files, check: Check) -> None:
    assert check(files) == []


@pytest.mark.parametrize(("module", "name"), ALL_CASES)
def test_planted_defect_is_caught(files: Files, fixtures_dir: Path, module: str, name: str) -> None:
    check, expected = CASES[module][name]
    problems = run_planted(files, fixtures_dir, module, name, check)
    assert problems, f"{module}/{name}: the defect was not caught"
    for message in expected:
        assert any(message in problem for problem in problems), f"{module}/{name}: no violation mentions {message!r}"


@pytest.mark.parametrize("module", MODULES)
def test_every_fixture_has_a_case(fixtures_dir: Path, module: str) -> None:
    on_disk = {path.stem for path in (fixtures_dir / module).glob("*.json")}
    assert on_disk == set(CASES[module])


@pytest.mark.parametrize(
    ("name", "job", "action", "writers"),
    [
        ("deploy.yml", "deploy", "deploy", ("Deploy (cfn_deploy.py)", "Terraform units")),
        (
            "destroy-dev.yml",
            "destroy",
            "destroy",
            ("Plan or destroy (cfn_destroy.py)", "Plan or destroy the units"),
        ),
    ],
)
def test_the_ownership_check_runs_always_and_before_any_write(
    files: Files, name: str, job: str, action: str, writers: tuple[str, ...]
) -> None:
    body = jobs(files.workflow(name))[job]
    step = named_step(body, "Ownership check") or {}
    assert step.get("run") == f"python aws/scripts/ownership.py --action {action}"
    assert "if" not in step and "continue-on-error" not in step
    order = step_names(body)
    assert all(order.index("Ownership check") < order.index(writer) for writer in writers)


def test_the_scanned_files_are_the_expected_ones(files: Files) -> None:
    names = {Path(p).name for p in files.workflow_paths()}
    assert names == set(CI_WORKFLOWS + SCAN_WORKFLOWS + DEPLOY_WORKFLOWS)
    assert files.action_paths() == [
        f"{ACTIONS_DIR}/{name}/action.yml" for name in ("front-checks", "setup-iac", "tf-units")
    ]
    assert {Path(p).name for p in _hash_locked_paths(files)} >= {
        "requirements-cfn.txt",
        "requirements-sam.txt",
        "requirements-scan.txt",
    }


def test_digest_changes_when_a_file_is_added(files: Files) -> None:
    changed = apply_fixture(files, {"edits": [{"op": "add", "file": f"{SCAN_DIR}/new.txt", "text": "x"}]})
    assert scan_digest(changed) != scan_digest(files)


def test_digest_does_not_read_generated_caches(files: Files) -> None:
    assert not any("__pycache__" in path for path in files.texts)


def test_job_permission_none_is_not_a_widening(files: Files) -> None:
    narrowed = apply_fixture(
        files,
        {
            "edits": [
                {
                    "op": "replace",
                    "file": f"{WORKFLOWS_DIR}/aws-ci.yml",
                    "old": "  scripts:\n",
                    "new": "  scripts:\n    permissions:\n      contents: none\n",
                }
            ]
        },
    )
    assert check_permissions(narrowed) == []


@pytest.mark.parametrize(
    "line",
    [
        '--require-hashes -r "$ROOT/aws/scripts/locks/requirements-cfn.txt"',
        'timeout 600 "$bin/cfn-lint" --regions us-east-2',
        'sam" validate --lint --region us-east-2',
        "bash scripts/ci/no_identifiers.sh",
        "-m pytest scripts/e2e/tests/test_auth_e2e.py",
        "lint-imports",
    ],
)
def test_ci_script_keeps_the_guarded_commands(repo_root: Path, line: str) -> None:
    """The job commands live in scripts/ci_local.sh; the guards that used to read the workflows read it here."""
    script = (repo_root / "scripts" / "ci_local.sh").read_text(encoding="utf-8")
    assert line in script
    assert "checkov -" not in script.lower()
