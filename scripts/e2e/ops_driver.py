"""The monitor console of the three-console end-to-end test: `calc-ops watch` as the operator, shown live.

Usage:
    python scripts/e2e/ops_driver.py --run-dir <run folder>/console-ops [--env dev|prod]
        [--stack stk-useast2-oecalc-ws-<env>] [--region us-east-2] [--profile tf-local-admin-<env>]
        [--secrets-file .secrets/test-users-<env>.json]
        [--max-seconds 150] [--hold 15] [--ready-file <path>] [--window none|left|center|right]

It signs in as test-ops@example.com (the password comes from the secrets file and is never printed: the screen shows
"********") and runs the real `calc-ops watch` (calc_cli.ops_app) with --max-seconds. The output of the monitor goes
through to the console line by line as the app prints it, so the recording shows events arriving, and every event line
is stored with its arrival time (UTC milliseconds).

Start order: this console starts first. When "Watching /ops/*" is printed it creates --ready-file (if given). The user
drivers run with --wait-file <that file> and begin only then, so the monitor never misses a connected line.
--max-seconds counts from that moment: it must cover the longest user run plus the 10 seconds allowed for late events.

Writes into the run folder:
    run.log         one line per step (e2e_log.py format and secret guard)
    transcript.txt  everything shown on the screen
    results.json    steps, plus "events": one entry per monitor line with its arrival time (arrived_at_ms)
                    {kind: operation, user, transport, tx_id, line} or {kind: session, user, state, line}

Exit codes: 0 every step passed, 1 a step failed, 2 usage or precondition error.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_env
from cli_driver import (
    ANSI,
    BOLD,
    CYAN,
    DIM,
    GREEN,
    RED,
    Session,
    Step,
    make_deps,
    resolve,
)
from e2e_console import LiveTee, OutputLine, place_console, utf8_stdout

try:
    from calc_cli.calc_app import create_app as create_calc_app
    from calc_cli.common.config import CalcHome
    from calc_cli.ops_app import OpsDependencies
    from calc_cli.ops_app import create_app as create_ops_app
    from rich.console import Console
    from typer.testing import CliRunner
except ImportError as missing:  # pragma: no cover - precondition
    sys.exit(f"calc_cli is not installed ({missing}); run: pip install -e aws/src/calc_core -e cli")

OPS_USER = "test-ops@example.com"
WATCHING = "Watching /ops/*"
OPERATION_LINE = re.compile(
    r"^\d\d:\d\d:\d\d (?P<user>\S+) (?P<transport>graphql|websocket) .+ txId (?P<tx_id>[0-9a-f-]{36})$"
)
SESSION_LINE = re.compile(r"^\d\d:\d\d:\d\d (?P<user>\S+) (?P<state>connected|disconnected)$")
USER_PREFIX_LENGTH = 8


def parse_event(line: OutputLine) -> dict[str, Any] | None:
    """Structured event of a monitor output line, None for other lines (Watching, Received, warnings)."""
    text = ANSI.sub("", line.text).strip()
    if match := OPERATION_LINE.match(text):
        return {
            "kind": "operation",
            "user": match["user"][:USER_PREFIX_LENGTH],
            "transport": match["transport"],
            "tx_id": match["tx_id"],
            "arrived_at_ms": line.at_ms,
            "line": text,
        }
    if match := SESSION_LINE.match(text):
        return {
            "kind": "session",
            "user": match["user"][:USER_PREFIX_LENGTH],
            "state": match["state"],
            "arrived_at_ms": line.at_ms,
            "line": text,
        }
    return None


def build_ops_steps(stack: str, region: str, profile: str, max_seconds: float) -> list[Step]:
    """Scenario of the monitor console."""
    return [
        Step(
            "01",
            "configure from the stack outputs",
            ["configure", "--stack", stack, "--region", region, "--profile", profile],
            0,
            ["Configuration saved"],
        ),
        Step("02", "sign in as the operator", ["login"], 0, ["Signed in."], login_as=OPS_USER),
        Step(
            "03",
            f"watch live operations for {max_seconds:g} seconds",
            ["watch", "--max-seconds", f"{max_seconds:g}"],
            0,
            [WATCHING, "Received "],
            kind="watch",
        ),
    ]


def run_cli_step(step: Step, session: Session, runner: CliRunner, home: CalcHome) -> bool:
    """`calc configure` and `calc login` through the real app; the output is shown when the command ends."""
    args = [resolve(item, session.tx_ids) for item in step.args]
    shown = "calc " + " ".join(args)
    show_header(session, step, shown)
    if step.login_as:
        session.show(f"Email: {step.login_as}")
        session.show("Password: ********")
    started = time.monotonic()
    result = runner.invoke(create_calc_app(make_deps(session, home, OPS_USER)), args)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    lines = ANSI.sub("", result.output.rstrip()).splitlines()
    for line in lines:
        session.show(line)
    return finish_step(step, session, shown, result.exit_code, lines, elapsed_ms)


def run_watch_step(
    step: Step,
    session: Session,
    runner: CliRunner,
    home: CalcHome,
    ready_file: Path | None,
    events: list[dict[str, Any]],
) -> bool:
    """`calc-ops watch` through the real app; every line goes to the console as the app prints it."""
    shown = "calc-ops " + " ".join(step.args)
    show_header(session, step, shown)

    def on_line(line: OutputLine) -> None:
        if line.text == WATCHING and ready_file:
            ready_file.write_text(datetime.now(UTC).isoformat(), encoding="utf-8")
        event = parse_event(line)
        if event:
            events.append(event)

    tee = LiveTee(sys.stdout, on_line)
    console = Console(file=tee, force_terminal=True, highlight=False)
    deps = OpsDependencies(home=home, out=console, err=console)
    started = time.monotonic()
    result = runner.invoke(create_ops_app(deps), step.args)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    session.transcript.extend(line.text for line in tee.lines)
    if result.exception is not None and not isinstance(result.exception, SystemExit):
        session.show(f"unhandled exception in the CLI: {type(result.exception).__name__}", RED)
    return finish_step(
        step, session, shown, result.exit_code, [line.text for line in tee.lines], elapsed_ms
    )


def show_header(session: Session, step: Step, shown: str) -> None:
    session.show()
    session.show(f"# {step.number} {step.title}", DIM)
    session.show(f"$ {shown}", BOLD + CYAN)


def finish_step(
    step: Step, session: Session, shown: str, exit_code: int, lines: list[str], elapsed_ms: int
) -> bool:
    """Compare exit code and expected lines, show the verdict, log and record the step."""
    missing = [item for item in step.contains if not any(item in line for line in lines)]
    passed = exit_code == step.exit_code and not missing
    verdict = "PASS" if passed else "FAIL"
    session.show(
        f"exit code {exit_code} (expected {step.exit_code}) {verdict} {elapsed_ms} ms",
        GREEN if passed else RED,
    )
    detail = f"expected exit {step.exit_code}" + (f"; missing {missing}" if missing else "")
    session.log(
        step.number, shown, f"{verdict.lower()} exit {exit_code}", f"{detail}; {elapsed_ms} ms"
    )
    session.results.append(
        {
            "step": step.number,
            "title": step.title,
            "command": shown,
            "exit_code": exit_code,
            "expected_exit_code": step.exit_code,
            "missing": missing,
            "unexpected": [],
            "passed": passed,
            "duration_ms": elapsed_ms,
            "user": OPS_USER,
            "unhandled_exception": None,
        }
    )
    return passed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Monitor console of the three-console e2e test.")
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument(
        "--env",
        choices=e2e_env.ENVIRONMENTS,
        default=e2e_env.default_env(),
        help="deployment to test (default: E2E_ENV or dev)",
    )
    parser.add_argument("--stack", default=None, help="default: stk-useast2-oecalc-ws-<env>")
    parser.add_argument("--region", default=e2e_env.REGION)
    parser.add_argument("--profile", default=None, help="default: tf-local-admin-<env>")
    parser.add_argument(
        "--secrets-file", type=Path, default=None, help="default: .secrets/test-users-<env>.json"
    )
    parser.add_argument(
        "--max-seconds", type=float, default=150.0, help="how long the monitor watches"
    )
    parser.add_argument(
        "--hold", type=float, default=15.0, help="seconds the summary stays on screen"
    )
    parser.add_argument(
        "--ready-file",
        type=Path,
        default=None,
        help="created once 'Watching /ops/*' is printed; the user drivers wait for it (--wait-file)",
    )
    parser.add_argument("--window", choices=["none", "left", "center", "right"], default="none")
    args = parser.parse_args(argv)
    args.stack = args.stack or e2e_env.stack_name(args.env)
    args.profile = args.profile or e2e_env.profile_name(args.env)
    args.secrets_file = args.secrets_file or e2e_env.secrets_file(args.env)
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        secrets = json.loads(args.secrets_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print(
            f"cannot read {args.secrets_file}; create the test users first",
            file=sys.stderr,
        )
        return 2
    if OPS_USER not in secrets:
        print(f"{args.secrets_file} lacks the operator user", file=sys.stderr)
        return 2
    utf8_stdout()
    place_console(args.window, 3)
    args.run_dir.mkdir(parents=True, exist_ok=True)
    if args.ready_file:
        args.ready_file.unlink(missing_ok=True)
    session = Session(args.run_dir, secrets, (0.0, 0.0), current_user=OPS_USER)
    steps = build_ops_steps(args.stack, args.region, args.profile, args.max_seconds)
    started_at = datetime.now(UTC).replace(microsecond=0)
    home_dir = Path(tempfile.mkdtemp(prefix="calc-e2e-ops-home-"))
    home, runner = CalcHome(home_dir), CliRunner()
    events: list[dict[str, Any]] = []
    session.show(
        f"calc-ops e2e - monitor console - stack {args.stack} ({args.region}) - started "
        f"{started_at.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        BOLD,
    )
    session.log(
        "00",
        "start driver",
        "ok",
        f"monitor; stack {args.stack} region {args.region} steps {len(steps)}",
    )
    aborted: Step | None = None
    try:
        for step in steps:
            ok = (
                run_watch_step(step, session, runner, home, args.ready_file, events)
                if step.kind == "watch"
                else run_cli_step(step, session, runner, home)
            )
            if not ok:
                aborted = step
                break
    finally:
        if aborted:
            session.log("ABORT", f"step {aborted.number}", "fail", aborted.title)
        runner.invoke(create_calc_app(make_deps(session, home, OPS_USER)), ["logout"])
        shutil.rmtree(home_dir, ignore_errors=True)
    ended_at = datetime.now(UTC).replace(microsecond=0)
    passed = sum(1 for item in session.results if item["passed"])
    summary = (
        f"RESULT: {'PASS' if aborted is None else 'FAIL at step ' + aborted.number} - {passed}/{len(steps)} "
        f"steps passed - {len(events)} monitor lines recorded"
    )
    session.show()
    session.show(summary, GREEN if aborted is None else RED)
    session.log("99", "end driver", "pass" if aborted is None else "fail", summary)
    (args.run_dir / "transcript.txt").write_bytes(
        ("\n".join(session.transcript) + "\n").encode("utf-8")
    )
    (args.run_dir / "results.json").write_bytes(
        json.dumps(
            {
                "stack": args.stack,
                "region": args.region,
                "user": "ops",
                "mode": "monitor",
                "started_at": started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "ended_at": ended_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "passed": aborted is None,
                "aborted_at_step": aborted.number if aborted else None,
                "tx_ids": {},
                "events": events,
                "steps": session.results,
            },
            indent=2,
        ).encode("utf-8")
    )
    time.sleep(max(args.hold, 0))
    return 0 if aborted is None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
