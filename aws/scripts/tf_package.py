"""Reproducible Lambda packages of the Terraform path: four functions and the ``calc_core`` layer.

Runs the same layer build and ``sam build`` as the CloudFormation path, then writes ``<out>/<package>.zip`` with
sorted entries, a fixed date and permissions, no ``__pycache__`` and no compression, so that the same sources give
the same bytes on any runner. The ``functions`` unit reads the folder from ``TG_PACKAGES_DIR``.

Usage: ``python aws/scripts/tf_package.py <output folder>``.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess

from cfn_build import build_layer
from iac_common import ScriptError, run_command

AWS_ROOT = Path(__file__).resolve().parents[1]
API_TEMPLATE = Path("cloudformation") / "templates" / "nested" / "api.yaml"
FUNCTIONS = {
    "calculate": "CalculateFunction",
    "authorizer": "WsAuthorizerFunction",
    "handler": "WsHandlerFunction",
    "ops-publisher": "OpsPublisherFunction",
}
FIXED_DATE = (1980, 1, 1, 0, 0, 0)
FILE_MODE = 0o100644
BUILD_TIMEOUT_SECONDS = 900


def write_zip(source: Path, target: Path) -> None:
    """Zip the files of ``source`` into ``target``; the result depends only on their paths and content."""
    files = sorted(
        (path.relative_to(source).as_posix(), path)
        for path in source.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix not in (".pyc", ".pyo")
    )
    if not files:
        raise ScriptError(f"the build of {target.stem} is empty")
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, path in files:
            entry = zipfile.ZipInfo(name, date_time=FIXED_DATE)
            entry.create_system = 3  # Unix on every platform
            entry.external_attr = FILE_MODE << 16
            archive.writestr(entry, path.read_bytes())


def build_packages(
    out_dir: Path,
    *,
    aws_root: Path = AWS_ROOT,
    run: Callable[..., CompletedProcess[str]] = run_command,
) -> list[Path]:
    """Build and zip every package into ``out_dir``; returns the zip files."""
    layer = build_layer(aws_root)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        build_dir = Path(work) / "build"
        command = ["sam", "build", "--template-file", str(aws_root / API_TEMPLATE), "--build-dir", str(build_dir)]
        result = run(command, timeout=BUILD_TIMEOUT_SECONDS)
        if result.returncode != 0:
            # The build output holds package names and paths only; the step runs before any credential exists.
            sys.stderr.write("\n".join(f"{result.stdout}\n{result.stderr}".splitlines()[-20:]) + "\n")
            raise ScriptError("'sam build' failed")
        sources = {"core": layer} | {name: build_dir / logical_id for name, logical_id in FUNCTIONS.items()}
        written = []
        for name, source in sources.items():
            target = out_dir / f"{name}.zip"
            write_zip(source, target)
            written.append(target)
    return written


def main(argv: list[str] | None = None) -> int:
    """Entry point. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Write the Lambda packages of the Terraform path.")
    parser.add_argument("out_dir", type=Path)
    arguments = parser.parse_args(argv)
    try:
        written = build_packages(arguments.out_dir)
    except ScriptError as error:
        sys.stderr.write(f"package build failed: {error}\n")
        return 1
    sys.stdout.write(f"{len(written)} packages written\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
