"""Offline check of the wiring between Terragrunt units and their components.

For every ``environments/common/<unit>.hcl``: each ``dependency.<name>.outputs.<output>`` it reads is an output of
that component, each input it passes is a variable of its component, and each variable without a default is passed
(by the unit or by ``root.hcl``). It reads the files as ``terraform fmt`` leaves them; nothing is initialized.

Usage (from the repository root): ``python aws/scripts/tf_wiring.py``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# TEMPORARY: outputs of the Events API, which arrives with the block release v0.8.0. The check fails as soon as the
# component declares one of them or no unit reads it, so the entry cannot stay behind.
PENDING_OUTPUTS = frozenset({("ops", "events_http_domain"), ("ops", "ops_namespace_arn")})

COMMENT = re.compile(r"^\s*(?:#|//).*$", re.MULTILINE)
DEPENDENCY = re.compile(r'^dependency "([\w-]+)" \{\n\s+config_path\s*=\s*"\.\./([\w-]+)"', re.MULTILINE)
REFERENCE = re.compile(r"\bdependency\.([\w-]+)\.outputs\.(\w+)")
INPUTS = re.compile(r"^inputs = \{\n(.*?)^\}", re.MULTILINE | re.DOTALL)
INPUT_KEY = re.compile(r"^  (\w+)\s*=", re.MULTILINE)
VARIABLE = re.compile(r'^variable "(\w+)" \{\n(.*?)^\}', re.MULTILINE | re.DOTALL)
OUTPUT = re.compile(r'^output "(\w+)"', re.MULTILINE)


def read(path: Path) -> str:
    return COMMENT.sub("", path.read_text(encoding="utf-8"))


def declarations(component: Path) -> tuple[dict[str, bool], set[str]]:
    """Variables of a component (name -> required) and its outputs."""
    text = "\n".join(read(path) for path in sorted(component.glob("*.tf")))
    variables = {name: not re.search(r"^  default\s*=", body, re.MULTILINE) for name, body in VARIABLE.findall(text)}
    return variables, set(OUTPUT.findall(text))


def inputs_of(text: str) -> set[str]:
    return {key for block in INPUTS.findall(text) for key in INPUT_KEY.findall(block)}


def check(tree: Path, pending: frozenset[tuple[str, str]] = PENDING_OUTPUTS) -> list[str]:
    """Return the problems of the units under ``tree`` (``aws/terraform``)."""
    units = sorted((tree / "environments" / "common").glob("*.hcl"))
    if not units:
        return ["no unit found in environments/common"]
    shared = inputs_of(read(tree / "environments" / "root.hcl"))
    problems: list[str] = []
    read_outputs: set[tuple[str, str]] = set()
    for path in units:
        unit, text = path.stem, read(path)
        variables, _ = declarations(tree / "components" / unit)
        if not variables:
            problems.append(f"{unit}: no component with variables")
            continue
        passed = inputs_of(text)
        problems += [f"{unit}: input '{name}' is not a variable" for name in sorted(passed - set(variables))]
        missing = {name for name, required in variables.items() if required} - passed - shared
        problems += [f"{unit}: required variable '{name}' is not passed" for name in sorted(missing)]
        declared = dict(DEPENDENCY.findall(text))
        for name, output in sorted(set(REFERENCE.findall(text))):
            if name not in declared:
                problems.append(f"{unit}: dependency '{name}' is read but not declared")
                continue
            target = declared[name]
            read_outputs.add((target, output))
            if (target, output) not in pending and output not in declarations(tree / "components" / target)[1]:
                problems.append(f"{unit}: '{output}' is not an output of the component '{target}'")
    for target, output in sorted(pending):
        if output in declarations(tree / "components" / target)[1] or (target, output) not in read_outputs:
            problems.append(f"remove the pending exception '{target}.{output}' of tf_wiring.py")
    return problems


def main(root: Path) -> int:
    problems = check(root / "aws" / "terraform")
    for problem in problems:
        print(f"::error::{problem}")
    for unit, name in sorted(PENDING_OUTPUTS):
        print(f"pending until v0.8.0, not checked: {unit}.{name}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path.cwd()))
