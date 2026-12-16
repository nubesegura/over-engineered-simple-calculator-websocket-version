"""Command line of the security-scan helpers: ``python -m security_scan <command>``."""

import argparse
import os
import tempfile
from collections.abc import Sequence
from pathlib import Path

from security_scan import generate
from security_scan.common import Runner, ScanError, git_toplevel, run_command, tracked_files
from security_scan.config import REPO_CONFIG_NAME, RepoConfig, load_repo_config
from security_scan.dependabot_check import run_check
from security_scan.gitleaks_range import build_log_opts
from security_scan.gitleaks_step import run_gitleaks
from security_scan.manifests import Manifest, find_manifests, report_manifests
from security_scan.pip_audit_step import run_pip_audit
from security_scan.snyk_step import Visibility, run_snyk
from security_scan.tools import TOOLS_FILE, fetch_tool, load_tools

HELPER_DIR = Path(".github") / "security-scan"
IGNORE_FILE = "pip-audit-ignore.yaml"
GITLEAKS_CONFIG = ".gitleaks.toml"


def _env(name: str) -> str:
    return os.environ.get(name, "")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="security_scan", description="Dependency and secrets scanning helpers.")
    parser.add_argument(
        "--root", type=Path, help="repository folder (default: the git work tree of the current folder)"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("manifests", help="list the Python dependency manifests")
    commands.add_parser("pip-audit", help="audit every manifest with pip-audit")
    snyk = commands.add_parser("snyk", help="test every manifest with Snyk Open Source")
    snyk.add_argument("--visibility", choices=("public", "private"), required=True)
    commands.add_parser("gitleaks", help="scan the commits of this event with gitleaks")
    commands.add_parser("dependabot-check", help="check .github/dependabot.yml against the manifests")
    gen = commands.add_parser("generate", help="generate or check the security-scan files of one repository")
    gen.add_argument("--repo", required=True)
    gen.add_argument("--rules-commit", required=True)
    gen.add_argument("--target", type=Path, default=Path("."))
    gen.add_argument("--check", action="store_true")
    gen.add_argument("--dependabot", action="store_true")
    gen.add_argument("--repos-file", type=Path)
    return parser


def _load(root: Path) -> tuple[RepoConfig, list[Manifest]]:
    config = load_repo_config(root / HELPER_DIR / REPO_CONFIG_NAME)
    return config, find_manifests(root, config.manifest_exclusions)


def _changed_files(root: Path, runner: Runner) -> list[str]:
    base, head = _env("PR_BASE_SHA"), _env("PR_HEAD_SHA")
    if _env("GITHUB_EVENT_NAME") != "pull_request" or not base or not head:
        return []
    result = runner(["git", "-C", str(root), "diff", "--name-only", f"{base}...{head}"])
    if result.returncode != 0:
        raise ScanError(f"cannot list the files changed by the pull request: {result.stderr.strip()[:200]}")
    return [line for line in result.stdout.splitlines() if line]


def _install(name: str) -> Path:
    tools = load_tools(generate.SCAN_DIR / TOOLS_FILE)
    destination = Path(_env("RUNNER_TEMP") or tempfile.gettempdir()) / "security-scan-bin"
    return fetch_tool(tools[name], destination)


def _execute(args: argparse.Namespace, runner: Runner) -> int:
    if args.command == "generate":
        return generate.run_generate(
            repo=args.repo,
            target=args.target.resolve(),
            rules_commit=args.rules_commit,
            check=args.check,
            dependabot=args.dependabot,
            repos_file=args.repos_file,
        )
    root = (args.root or git_toplevel(Path.cwd(), runner)).resolve()
    config, manifests = _load(root)
    if args.command == "manifests":
        report_manifests(manifests)
        return 0
    if args.command == "pip-audit":
        return run_pip_audit(manifests, root=root, ignore_path=root / HELPER_DIR / IGNORE_FILE, runner=runner)
    if args.command == "snyk":
        visibility: Visibility = args.visibility
        return run_snyk(
            manifests,
            root=root,
            visibility=visibility,
            event=_env("GITHUB_EVENT_NAME"),
            ref=_env("GITHUB_REF"),
            changed_files=_changed_files(root, runner),
            token=_env("SNYK_TOKEN"),
            install_snyk=lambda: _install("snyk"),
            runner=runner,
        )
    if args.command == "gitleaks":
        log_opts = build_log_opts(
            _env("GITHUB_EVENT_NAME"),
            base=_env("PR_BASE_SHA"),
            head=_env("PR_HEAD_SHA"),
            before=_env("PUSH_BEFORE"),
            after=_env("PUSH_AFTER"),
        )
        config_file = root / HELPER_DIR / GITLEAKS_CONFIG
        return run_gitleaks(
            binary=_install("gitleaks"), root=root, log_opts=log_opts, config=config_file, runner=runner
        )
    return run_check(root, manifests, tracked_files(root, runner), config.dependabot_known_limitations)


def main(argv: Sequence[str] | None = None, runner: Runner = run_command) -> int:
    """Run one command; a failure to give a verdict prints a workflow error and returns 1."""
    args = _parser().parse_args(argv)
    try:
        return _execute(args, runner)
    except (ScanError, ValueError) as error:
        print(f"::error::{' '.join(str(error).split())}")
        return 1
