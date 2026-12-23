"""Unit wiring check: a wrong output, input or missing variable fails, and the pending exception cannot stay."""

from __future__ import annotations

from pathlib import Path

import pytest

import tf_wiring

UNIT = """dependency "data" {
  config_path = "../data"
}

inputs = {
  table = dependency.data.outputs.table_name
}
"""
VARIABLES = 'variable "table" {\n  type = string\n}\n\nvariable "env_type" {\n  type = string\n}\n'
OUTPUTS = 'output "table_name" {\n  value = "t"\n}\n'
PENDING = frozenset({("data", "later")})


def tree(root: Path, unit: str, outputs: str) -> Path:
    files = {
        "environments/root.hcl": "inputs = {\n  env_type = local.env\n}\n",
        "environments/common/api.hcl": unit,
        "components/api/variables.tf": VARIABLES,
        "components/data/outputs.tf": outputs,
    }
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


@pytest.mark.parametrize(
    ("old", "new", "outputs", "pending", "expected"),
    [
        ("", "", OUTPUTS, frozenset(), ""),
        ("outputs.table_name", "outputs.tabel_name", OUTPUTS, frozenset(), "is not an output"),
        ("  table =", "  tabel =", OUTPUTS, frozenset(), "is not a variable"),
        ("  table = dependency.data.outputs.table_name\n", "", OUTPUTS, frozenset(), "is not passed"),
        ('dependency "data"', 'dependency "other"', OUTPUTS, frozenset(), "is read but not declared"),
        ("outputs.table_name", "outputs.later", OUTPUTS, PENDING, ""),
        ("outputs.table_name", "outputs.later", OUTPUTS + 'output "later" {\n}\n', PENDING, "remove the pending"),
        ("", "", OUTPUTS, PENDING, "remove the pending"),
    ],
)
def test_wiring(tmp_path: Path, old: str, new: str, outputs: str, pending: frozenset, expected: str) -> None:  # type: ignore[type-arg]
    problems = tf_wiring.check(tree(tmp_path, UNIT.replace(old, new), outputs), pending)
    assert (expected in "\n".join(problems)) if expected else not problems


def test_the_units_of_the_repository_are_wired(tmp_path: Path) -> None:
    assert tf_wiring.main(Path(__file__).resolve().parents[3]) == 0
    assert tf_wiring.check(tmp_path) == ["no unit found in environments/common"]
