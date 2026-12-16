"""Helper `run_js`: runs an APPSYNC_JS handler file under Node with a stub of the utils."""

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

NODE = shutil.which("node")
TIMEOUT_SECONDS = 20

_STUB = """
export const util = {
  unauthorized() { const e = new Error('Unauthorized'); e.kind = 'unauthorized'; throw e; },
  error(message, type) { const e = new Error(message); e.kind = 'error'; e.type = type; throw e; },
  dynamodb: { toMapValues: (values) => values },
};
"""

_DRIVER = """
import { readFileSync } from 'node:fs';
const [module, name] = process.argv.slice(2);
const ctx = JSON.parse(readFileSync(0, 'utf8'));
const out = { logs: [] };
console.log = (...parts) => out.logs.push(parts.join(' '));
try {
  out.result = (await import(module))[name](ctx) ?? null;
} catch (e) {
  out.refused = { kind: e.kind ?? 'crash', message: e.message, type: e.type ?? null };
}
process.stdout.write(JSON.stringify(out));
"""


@dataclass(frozen=True)
class Outcome:
    result: Any
    refused: dict[str, Any] | None
    logs: tuple[str, ...] = ()


def _run(source: Path, export: str, ctx: dict[str, Any], workdir: Path) -> Outcome:
    """Copy `source` next to a stub of the AppSync utils, call `export(ctx)`, report the outcome."""
    assert NODE is not None
    stub = workdir / "node_modules" / "@aws-appsync" / "utils"
    stub.mkdir(parents=True, exist_ok=True)
    (stub / "package.json").write_text('{"name":"@aws-appsync/utils","type":"module","main":"index.js"}')
    (stub / "index.js").write_text(_STUB)
    (workdir / "package.json").write_text('{"type":"module"}')
    (workdir / "handler.js").write_bytes(source.read_bytes())
    (workdir / "driver.js").write_text(_DRIVER)
    done = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [NODE, str(workdir / "driver.js"), str(workdir / "handler.js"), export],
        input=json.dumps(ctx),
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS,
        cwd=workdir,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    data = json.loads(done.stdout)
    return Outcome(result=data.get("result"), refused=data.get("refused"), logs=tuple(data["logs"]))


def run_js(source: Path, export: str, ctx: dict[str, Any]) -> Outcome:
    """Run `export(ctx)` from the APPSYNC_JS file `source`; skip the test when Node is missing."""
    if NODE is None:
        pytest.skip("node is not installed; the APPSYNC_JS handler tests need it")
    with tempfile.TemporaryDirectory() as workdir:
        return _run(source, export, ctx, Path(workdir))
