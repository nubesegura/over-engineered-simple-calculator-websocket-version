"""Build of the ``calc_core`` layer (requirement 2.6): a script, not a Makefile.

The layer holds the ``calc_core`` package under ``python/`` (Lambda adds that folder to ``sys.path``) and no
third-party code: boto3 comes with the runtime and the service dependencies are installed per function by
``sam build``. The output folder is the ``ContentUri`` of ``CoreLayer`` in ``nested/api.yaml``.

Usage: ``python aws/scripts/cfn_build.py``.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from iac_common import ScriptError

AWS_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_SOURCE = Path("src") / "calc_core" / "src" / "calc_core"
LAYER_DIR = Path(".build") / "layers" / "core"
IGNORED = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")


def build_layer(aws_root: Path = AWS_ROOT) -> Path:
    """Rebuild ``<aws_root>/.build/layers/core`` from the package source and return it."""
    source = aws_root / PACKAGE_SOURCE
    if not (source / "__init__.py").is_file():
        raise ScriptError("the calc_core package source is missing")
    layer = aws_root / LAYER_DIR
    try:
        shutil.rmtree(layer, ignore_errors=True)
        shutil.copytree(source, layer / "python" / source.name, ignore=IGNORED)
    except OSError as exc:
        raise ScriptError(f"the layer could not be built ({type(exc).__name__})") from None
    return layer


def main() -> int:
    """Entry point. Returns the exit code."""
    try:
        build_layer()
    except ScriptError as error:
        sys.stderr.write(f"layer build failed: {error}\n")
        return 1
    sys.stdout.write("layer built\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
