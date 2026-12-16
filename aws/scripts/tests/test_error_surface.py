"""Error surface tests: nothing that identifies the account or a secret reaches a log, and empty values are refused.

Each check returns a list of violations. It must return an empty list on the real files and the listed messages on
a copy with one planted defect (a small file under ``fixtures/error_surface/<module>``, a list of text edits applied
to the in-memory copy, the same format as the workflow fixtures). Offline only; nothing calls AWS or GitHub.

Three checks:

* ``check_workflow_output_echo``: a ``run:`` block never echoes or prints a variable that holds an identifier, a
  secret or a step output (the only allowed echo of such a value is ``::add-mask::``);
* ``check_script_output_prints``: the same for the Python scripts of ``aws/scripts`` (``print``, ``write``,
  ``annotate``, ``report``), unless the value goes through ``sanitize`` first;
* ``check_front_checks_refuse_empty``: the script ``front_checks.py`` (executed from the in-memory text, so a planted
  defect changes it) refuses a missing, empty or blank required value, names only the variable, and refuses an
  ``IAC_TOOL`` other than ``cloudformation`` without printing it.

The scripts under ``scripts/e2e`` are not scanned here (a separate area with its own redaction tests).
"""

from __future__ import annotations

import ast
import importlib.util
import io
import re
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from test_workflows import Files, apply_fixture, load_files, logical_lines, run_blocks, run_planted

Check = Callable[[Files], list[str]]
SCRIPTS_DIR = "aws/scripts"
FRONT_CHECKS = f"{SCRIPTS_DIR}/front_checks.py"

# --------------------------------------------------------------------------
# What counts as an output variable
# --------------------------------------------------------------------------

# Shell variables (upper case, as the runner and the workflows name them) that hold an identifier, a secret or a
# resolved value. ``GITHUB_OUTPUT`` is only ever a redirect target, never an argument.
SENSITIVE_SHELL = re.compile(
    r"(?:ROLE_ARN|AWS_ACCOUNT_ID|SUPPORT_EMAIL|ACTUAL_ACCOUNT|EXPECTED_ACCOUNT|COGNITO_[A-Z0-9_]+"
    r"|[A-Z0-9_]*(?:ARN|BUCKET|CERTIFICATE|DOMAIN|HOST|TOKEN|SECRET|PASSWORD|URL)[A-Z0-9_]*)"
)
# Python identifiers and identifier-like string keys that hold the same kind of value.
SENSITIVE_PYTHON = re.compile(
    r"output|arn$|^arn|account|email|bucket|certificate|domain|host|secret|token|password|url|pool_?id|client_?id",
    re.IGNORECASE,
)
SINK_FUNCTIONS = frozenset({"print", "report", "write", "writelines", "write_summary", "write_output", "annotate"})
SANITIZERS = frozenset({"sanitize", "len", "type", "bool"})

_ARGUMENT = r"""(?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s;&|<>"']+)"""
SHELL_PRINT = re.compile(rf"(?<![\w$./-])(?:echo|printf)((?:\s+{_ARGUMENT})*)")
SHELL_EXPANSION = re.compile(r"\$\{?(!?)([A-Za-z_][A-Za-z0-9_]*)")
EXPRESSION_OUTPUT = re.compile(r"\$\{\{[^}]*\b(?:outputs|secrets|vars)\.[^}]*\}\}")
COMMAND_SUBSTITUTION = re.compile(r"\$\(|`")
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------


def _expanded_arguments(arguments: str) -> str:
    """The arguments of an echo without the single-quoted words (the shell does not expand those)."""
    return " ".join(word for word in re.findall(_ARGUMENT, arguments) if not word.startswith("'"))


def _echo_problems(line: str) -> list[str]:
    problems = []
    for match in SHELL_PRINT.finditer(line):
        text = _expanded_arguments(match.group(1))
        if "::add-mask::" in text:
            continue
        for indirect, name in SHELL_EXPANSION.findall(text):
            if indirect:
                problems.append(f"indirect expansion of ${{!{name}}}")
            elif SENSITIVE_SHELL.fullmatch(name):
                problems.append(f"expansion of ${name}")
        if COMMAND_SUBSTITUTION.search(text):
            problems.append("command substitution")
        problems += [f"expression {found.group(0)}" for found in EXPRESSION_OUTPUT.finditer(text)]
    return problems


def check_workflow_output_echo(files: Files) -> list[str]:
    """No ``echo`` or ``printf`` of an identifier, a secret, a command result or a step output in a run block."""
    problems = []
    for path, script in run_blocks(files):
        for line in logical_lines(script):
            problems += [f"{path}: echo of an output variable: {problem}" for problem in _echo_problems(line)]
    return problems


def _identifiers(node: ast.AST) -> Iterator[str]:
    """Names, attributes and identifier-like string keys of an expression, not looking inside a sanitizer call."""
    if isinstance(node, ast.Call) and _call_name(node) in SANITIZERS:
        return
    if isinstance(node, ast.IfExp):
        # The condition only selects a literal; a value that is merely tested is not printed.
        yield from _identifiers(node.body)
        yield from _identifiers(node.orelse)
        return
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, ast.Attribute):
        yield node.attr
    elif isinstance(node, ast.Constant) and isinstance(node.value, str) and IDENTIFIER.fullmatch(node.value):
        yield node.value
    for child in ast.iter_child_nodes(node):
        yield from _identifiers(child)


def _call_name(call: ast.Call) -> str:
    func = call.func
    return func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""


def script_paths(files: Files) -> list[str]:
    """The Python scripts of ``aws/scripts`` (not the tests, which are not under the run-time surface)."""
    return sorted(
        path
        for path in files.texts
        if path.startswith(f"{SCRIPTS_DIR}/") and path.endswith(".py") and path.count("/") == SCRIPTS_DIR.count("/") + 1
    )


def check_script_output_prints(files: Files) -> list[str]:
    """No print, write, annotation or report call of the scripts takes an output variable that is not sanitized."""
    problems = []
    for path in script_paths(files):
        for node in ast.walk(ast.parse(files.texts[path])):
            if not isinstance(node, ast.Call) or _call_name(node) not in SINK_FUNCTIONS:
                continue
            for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
                for identifier in _identifiers(argument):
                    if SENSITIVE_PYTHON.search(identifier):
                        problems.append(
                            f"{path}:{node.lineno}: {_call_name(node)} prints an output variable: {identifier}"
                        )
    return problems


# The blanks a required value may have: not set at all, empty, spaces, other whitespace.
BLANKS = (None, "", "   ", "\t\n")
ALWAYS_REQUIRED = ("ROLE_ARN", "AWS_ACCOUNT_ID")
DEPLOY_REQUIRED = ("SUPPORT_EMAIL", "COGNITO_USER_POOL_ID", "COGNITO_APP_CLIENT_ID", "COGNITO_PUBLIC_APP_CLIENT_ID")
SENTINELS = {
    "IAC_TOOL": "cloudformation",
    "ROLE_ARN": "sentinel-role-value",
    "AWS_ACCOUNT_ID": "sentinel-account-value",
    "SUPPORT_EMAIL": "sentinel-mail-value",
    "COGNITO_USER_POOL_ID": "sentinel-pool-value",
    "COGNITO_APP_CLIENT_ID": "sentinel-web-client-value",
    "COGNITO_PUBLIC_APP_CLIENT_ID": "sentinel-public-client-value",
}


class _NoAws:
    """A client that fails the check when it is used: an empty value must be refused before any AWS call."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"AWS client used ({name})")


def load_module_from_text(name: str, source: str) -> ModuleType:
    """Execute a script from its text (so a planted defect is what runs); the module is removed afterwards."""
    spec = importlib.util.spec_from_loader(name, loader=None)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(source, name, "exec"), module.__dict__)  # noqa: S102 - the repository's own script, in memory
    finally:
        del sys.modules[name]
    return module


def _try_front_checks(module: ModuleType, env: str, deploy: bool, environ: dict[str, str]) -> BaseException | None:
    out = io.StringIO()
    masker = module.Masker(out=out, environ={})
    clients = module.Clients(sts=_NoAws(), ssm=_NoAws(), acm=_NoAws(), apigateway=_NoAws())
    try:
        module.run_front_checks(env, deploy=deploy, environ=environ, clients=clients, masker=masker)
    except BaseException as error:  # noqa: BLE001 - any outcome is reported, including a failing planted defect
        return error
    return None


def _refusal_problems(module: ModuleType, label: str, error: BaseException | None, names: tuple[str, ...]) -> list[str]:
    """Why the outcome of one run is not a refusal that names the variable and prints no value."""
    if not isinstance(error, module.FrontCheckError):
        return [f"{label}: accepted, not refused before AWS"]
    message = str(error)
    problems = [f"{label}: the message does not name {name}" for name in names if name not in message]
    problems += [f"{label}: the message prints a value" for value in SENTINELS.values() if value in message]
    return problems


def check_front_checks_refuse_empty(files: Files) -> list[str]:
    """Every required value is refused when missing, empty or blank, before any AWS call, naming only the variable."""
    module = load_module_from_text("front_checks_under_test", files.texts[FRONT_CHECKS])
    problems = []
    for deploy in (False, True):
        for name in ALWAYS_REQUIRED + (DEPLOY_REQUIRED if deploy else ()):
            for blank in BLANKS:
                environ = {key: value for key, value in SENTINELS.items() if key != name}
                if blank is not None:
                    environ[name] = blank
                error = _try_front_checks(module, "dev", deploy, environ)
                label = f"{name} {blank!r} (deploy={deploy})"
                problems += _refusal_problems(module, label, error, (name,))
    for value in ("terraform", "Cloudformation", "sentinel-tool-value"):
        error = _try_front_checks(module, "dev", True, {**SENTINELS, "IAC_TOOL": value})
        if not isinstance(error, module.FrontCheckError):
            problems.append(f"{value!r}: IAC_TOOL accepted")
        elif value in str(error):
            problems.append(f"{value!r}: the IAC_TOOL message prints the value")
    return problems


# --------------------------------------------------------------------------
# Fixtures and tests
# --------------------------------------------------------------------------

CASES: dict[str, dict[str, tuple[Check, tuple[str, ...]]]] = {
    "workflow_echo": {
        "echo_role_arn": (
            check_workflow_output_echo,
            ("deploy.yml: echo of an output variable: expansion of $ROLE_ARN",),
        ),
        "echo_actual_account": (
            check_workflow_output_echo,
            ("front-checks/action.yml", "expansion of $ACTUAL_ACCOUNT"),
        ),
        "echo_indirect_value": (check_workflow_output_echo, ("deploy.yml", "indirect expansion of ${!name}")),
        "echo_step_output": (
            check_workflow_output_echo,
            ("deploy.yml", "expression ${{ steps.build.outputs.bucket }}"),
        ),
        "echo_command_result": (check_workflow_output_echo, ("deploy.yml", "command substitution")),
        "printf_support_email": (check_workflow_output_echo, ("deploy.yml", "expansion of $SUPPORT_EMAIL")),
        "echo_to_github_output": (check_workflow_output_echo, ("deploy.yml", "expansion of $COGNITO_USER_POOL_ID")),
        "echo_after_and": (check_workflow_output_echo, ("destroy-dev.yml", "expansion of $AWS_ACCOUNT_ID")),
        "echo_secret_expression": (
            check_workflow_output_echo,
            ("destroy-dev.yml", "expression ${{ secrets.ROLE_ARN }}"),
        ),
        "echo_bucket_variable": (check_workflow_output_echo, ("deploy.yml", "expansion of $ARTIFACTS_BUCKET")),
    },
    "script_prints": {
        "report_outputs": (check_script_output_prints, ("cfn_deploy.py", "report prints an output variable: outputs")),
        "write_account_from_environment": (
            check_script_output_prints,
            ("cfn_build.py", "write prints an output variable: AWS_ACCOUNT_ID"),
        ),
        "annotate_bucket": (
            check_script_output_prints,
            ("front_checks.py", "annotate prints an output variable: artifacts_bucket"),
        ),
        "print_account_id": (
            check_script_output_prints,
            ("cfn_destroy.py", "print prints an output variable: account_id"),
        ),
        "summary_certificate": (
            check_script_output_prints,
            ("front_checks.py", "write_summary prints an output variable: ws_certificate_arn"),
        ),
        "keyword_argument": (
            check_script_output_prints,
            ("cfn_deploy.py", "report prints an output variable: support_email"),
        ),
    },
    "front_checks": {
        "empty_value_not_detected": (check_front_checks_refuse_empty, ("accepted",)),
        "whitespace_accepted": (check_front_checks_refuse_empty, ("'   ' (deploy=False): accepted",)),
        "role_arn_not_required": (check_front_checks_refuse_empty, ("ROLE_ARN None (deploy=False): accepted",)),
        "support_email_not_required": (check_front_checks_refuse_empty, ("SUPPORT_EMAIL '' (deploy=True)",)),
        "account_id_not_required": (check_front_checks_refuse_empty, ("AWS_ACCOUNT_ID '' (deploy=False): accepted",)),
        "message_prints_values": (check_front_checks_refuse_empty, ("the message prints a value",)),
        "message_without_names": (check_front_checks_refuse_empty, ("the message does not name ROLE_ARN",)),
        "iac_tool_terraform_allowed": (check_front_checks_refuse_empty, ("'terraform': IAC_TOOL accepted",)),
        "iac_tool_check_removed": (check_front_checks_refuse_empty, ("'terraform': IAC_TOOL accepted",)),
        "iac_tool_value_printed": (check_front_checks_refuse_empty, ("the IAC_TOOL message prints the value",)),
        "deploy_values_not_required": (check_front_checks_refuse_empty, ("accepted, not refused before AWS",)),
    },
}
ALL_CASES = [(module, name) for module, cases in CASES.items() for name in cases]


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return Path(__file__).resolve().parent / "fixtures" / "error_surface"


@pytest.fixture(scope="session")
def files(repo_root: Path) -> Files:
    loaded = load_files(repo_root)
    for path in sorted((repo_root / SCRIPTS_DIR).glob("*.py")):
        loaded.texts[path.relative_to(repo_root).as_posix()] = path.read_bytes().decode("utf-8")
    return loaded


@pytest.mark.parametrize(
    "check", [check_workflow_output_echo, check_script_output_prints, check_front_checks_refuse_empty]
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


@pytest.mark.parametrize("module", tuple(CASES))
def test_every_fixture_has_a_case(fixtures_dir: Path, module: str) -> None:
    on_disk = {path.stem for path in (fixtures_dir / module).glob("*.json")}
    assert on_disk == set(CASES[module])


def test_the_scripts_are_found(files: Files) -> None:
    names = {Path(path).name for path in script_paths(files)}
    assert {"cfn_deploy.py", "cfn_destroy.py", "front_checks.py", "mask.py", "post_destroy_check.py"} <= names
    assert not any("/tests/" in path for path in script_paths(files))


@pytest.mark.parametrize(
    "line",
    [
        'echo "::add-mask::$ACTUAL_ACCOUNT"',
        'echo "Mode: $MODE" >> "$GITHUB_STEP_SUMMARY"',
        'echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"',
        "echo 'the $ROLE_ARN text is not expanded inside single quotes'",
        "echo \"::error::Secret '$secret' is not set in the '$TARGET' GitHub environment\"",
        'echo "x=1" >> "$GITHUB_OUTPUT"',
    ],
)
def test_echo_of_other_values_is_allowed(line: str) -> None:
    assert _echo_problems(line) == []


def test_sanitized_values_may_be_printed() -> None:
    source = "def f(masker, outputs, report):\n    report(masker.sanitize(outputs))\n    report(len(outputs))\n"
    changed = Files({f"{SCRIPTS_DIR}/example.py": source})
    assert check_script_output_prints(changed) == []


def test_unsanitized_value_in_a_nested_call_is_reported() -> None:
    changed = Files({f"{SCRIPTS_DIR}/example.py": "def f(report, outputs):\n    report(str(outputs))\n"})
    assert check_script_output_prints(changed) != []


def test_apply_fixture_leaves_the_original_files_alone(files: Files) -> None:
    before = files.texts[FRONT_CHECKS]
    apply_fixture(files, {"edits": [{"op": "replace", "file": FRONT_CHECKS, "old": "_read", "new": "_peek"}]})
    assert files.texts[FRONT_CHECKS] == before
