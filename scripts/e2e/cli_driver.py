"""Scripted end-to-end session of the `calc` CLI against a deployed stack (dev by default, prod with --env prod), shown in a visible console.

Usage:
    python scripts/e2e/cli_driver.py --run-dir <run folder> [--env dev|prod] [--stack stk-useast2-oecalc-ws-<env>]
        [--region us-east-2] [--profile tf-local-admin-<env>] [--secrets-file .secrets/test-users-<env>.json] [--pause 2.0-4.0] [--hold 15]
        [--user both|1|2] [--start-at <epoch seconds>] [--wait-file <path>] [--window none|left|center|right]
        [--mode graphql|session]

Modes: --user both (default) runs 20 steps in one console, user 1 then user 2. Parallel mode runs two drivers at the
same time, --user 1 --window left and --user 2 --window right, each in its own console and run folder (console-1,
console-2) with the same --start-at: 16 steps each, own operations per user, and every history is checked for the
absence of the other user's rows while both sessions write.

It runs the real `calc` application (calc_cli.calc_app.create_app) with every command in order, against the real
Cognito user pool and AppSync API, and prints each command and its output like a terminal so the screen recording
shows the session. Only two things are replaced: the email and password prompts read the test-user secrets file
(the password is never printed: the screen shows "********"), and the ~/.calc folder is a temporary folder that is
deleted at the end, so the owner's own configuration and tokens are not touched.

Writes into the run folder:
    run.log         one line per step (e2e_log.py format and secret guard)
    transcript.txt  everything shown on the screen (commands and outputs)
    results.json    per step: command, exit code, expected, pass or fail, duration; txIds; start and end times

--mode session (needs --user 1 or 2) is the live WebSocket scenario of the three-console test: sign in, run `calc
session` through the real app with the lines of the scenario typed by the driver (five operations of that user, one
DIVIDE_BY_ZERO, one invalid input, then `exit`), `history --since` must list the five operations, logout. It records
each txId with the time it was printed (UTC ms) and the first 8 characters of the user's sub (never the whole sub) in
results.json, for verify_three_consoles.py. --wait-file makes the driver wait until that file exists (the monitor
console, ops_driver.py, creates it once it is watching) and then start; --start-at is the older way (epoch seconds).

Stops at the first step whose exit code or output differs from the expectation (ABORT), signs out and exits 1.
Exit codes: 0 every step passed, 1 a step failed (ABORT), 2 usage or precondition error.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_env
from e2e_console import LiveTee, OutputLine, place_console, utf8_stdout
from e2e_log import RefusedLine, write_line

try:
    from calc_cli.calc_app import Dependencies, create_app
    from calc_cli.common import auth
    from calc_cli.common.config import CalcHome
    from rich.console import Console
    from typer.testing import CliRunner
except ImportError as missing:  # pragma: no cover - precondition
    sys.exit(f"calc_cli is not installed ({missing}); run: pip install -e aws/src/calc_core -e cli")

USER_1 = "test-user-1@example.com"
USER_2 = "test-user-2@example.com"
WAIT_FILE_TIMEOUT_SECONDS = 240.0
TX_ID = re.compile(r"txId: ([0-9a-f-]{36})")
# Rich highlights numbers with ANSI codes; expectations are checked on the plain text.
ANSI = re.compile(r"\x1b\[[0-9;]*m")
CYAN, GREEN, RED, DIM, BOLD, RESET = (
    "\033[36m",
    "\033[32m",
    "\033[31m",
    "\033[2m",
    "\033[1m",
    "\033[0m",
)


@dataclass
class Step:
    """One CLI command and what it must produce."""

    number: str
    title: str
    args: list[str]
    exit_code: int
    contains: list[str] = field(default_factory=list)
    absent: list[str] = field(default_factory=list)
    login_as: str | None = None  # email whose password the prompts return
    capture: str | None = None  # name under which the txId of the output is kept
    kind: str = "cli"  # "cli": one command; "session": the live `calc session`; "identity": read the sub prefix
    user: str = ""  # "1" or "2" for the kinds "session" and "identity"


@dataclass
class Session:
    """State shared by the steps."""

    run_dir: Path
    secrets: dict[str, str]
    pause: tuple[float, float]
    transcript: list[str] = field(default_factory=list)
    results: list[dict[str, Any]] = field(default_factory=list)
    tx_ids: dict[str, str] = field(default_factory=dict)
    current_user: str = USER_1
    retried_expression: str = "10 / 2"  # the step 11 retry must leave exactly one history row
    operations: list[dict[str, Any]] = field(
        default_factory=list
    )  # session mode: txId and print time per operation
    sub_prefix: str = ""  # session mode: first 8 characters of the user's sub

    def show(self, text: str = "", color: str = "") -> None:
        print(f"{color}{text}{RESET}" if color else text, flush=True)
        self.transcript.append(text)

    def log(self, *fields: str) -> None:
        try:
            write_line(self.run_dir / "run.log", list(fields), list(self.secrets.values()))
        except RefusedLine as refused:
            self.show(f"[log line refused by the secret guard: {refused}]", RED)


def build_steps(stack: str, region: str, profile: str, started_iso: str) -> list[Step]:
    """The scenario. {tx:<name>} in args or expectations is replaced by a captured txId."""
    return [
        Step(
            "01",
            "configure from the stack outputs",
            ["configure", "--stack", stack, "--region", region, "--profile", profile],
            0,
            ["Configuration saved"],
        ),
        Step("02", "history before login is refused", ["history"], 1, ["not signed in"]),
        Step("03", "sign in as user 1", ["login"], 0, ["Signed in."], login_as=USER_1),
        Step("04", "whoami shows user 1", ["whoami"], 0, [f"email: {USER_1}", "sub: "]),
        Step("05", "divide", ["compute", "10 / 2"], 0, ["5", "txId: "], capture="div"),
        Step(
            "06", "add with decimals", ["compute", "7 + 3.5"], 0, ["10.5", "txId: "], capture="add"
        ),
        Step("07", "multiply", ["compute", "6 * 7"], 0, ["42", "txId: "], capture="mul"),
        Step(
            "08", "subtract to a negative", ["compute", "1 - 4"], 0, ["-3", "txId: "], capture="sub"
        ),
        Step(
            "09",
            "divide by zero is a business error",
            ["compute", "8 / 0"],
            2,
            ["DIVIDE_BY_ZERO", "txId: "],
            capture="dbz",
        ),
        Step("10", "invalid expression is rejected locally", ["compute", "abc"], 1, ["error:"]),
        Step(
            "11",
            "retry with the same txId returns the same result",
            ["compute", "10 / 2", "--tx-id", "{tx:div}"],
            0,
            ["5", "txId: {tx:div}"],
        ),
        Step(
            "12",
            "same txId with another payload is a conflict",
            ["compute", "9 / 3", "--tx-id", "{tx:div}"],
            1,
            ["already used with a different payload"],
        ),
        Step(
            "13",
            "history since the start of the run lists every calculation once",
            ["history", "--since", started_iso],
            0,
            ["10 / 2", "7 + 3.5", "6 * 7", "1 - 4", "8 / 0", "DIVIDE_BY_ZERO"],
            absent=["9 / 3"],
        ),
        Step(
            "14",
            "history --last 3 shows the newest first",
            ["history", "--last", "3"],
            0,
            ["8 / 0", "1 - 4", "6 * 7"],
            absent=["7 + 3.5"],
        ),
        Step("15", "sign out user 1", ["logout"], 0, ["Signed out."]),
        Step("16", "sign in as user 2", ["login"], 0, ["Signed in."], login_as=USER_2),
        Step(
            "17",
            "user 2 does not see the history of user 1",
            ["history", "--last", "50"],
            0,
            [],
            absent=["7 + 3.5", "6 * 7"],
        ),
        Step("18", "user 2 computes", ["compute", "2 + 2"], 0, ["4", "txId: "], capture="u2"),
        Step("19", "sign out user 2", ["logout"], 0, ["Signed out."]),
        Step("20", "compute after logout is refused", ["compute", "1 + 1"], 1, ["not signed in"]),
    ]


# Parallel mode: each console signs in as one user and uses its own operations, so each history can be checked for the
# absence of the other user's rows while both sessions run at the same time.
USER_OPS: dict[str, dict[str, tuple[str, str]]] = {
    "1": {
        "div": ("10 / 2", "5"),
        "add": ("7 + 3.5", "10.5"),
        "mul": ("6 * 7", "42"),
        "sub": ("1 - 4", "-3"),
        "dbz": ("8 / 0", "DIVIDE_BY_ZERO"),
        "conflict": ("9 / 3", ""),
    },
    "2": {
        "div": ("9 / 4", "2.25"),
        "add": ("2 + 2.5", "4.5"),
        "mul": ("5 * 5", "25"),
        "sub": ("3 - 10", "-7"),
        "dbz": ("4 / 0", "DIVIDE_BY_ZERO"),
        "conflict": ("8 / 2", ""),
    },
}
STORED = ("div", "add", "mul", "sub")
OPERATION_NAMES = (*STORED, "dbz")


def build_user_steps(
    user: str, stack: str, region: str, profile: str, started_iso: str
) -> list[Step]:
    """Scenario of one console in parallel mode (user "1" or "2")."""
    email = USER_1 if user == "1" else USER_2
    mine, theirs = USER_OPS[user], USER_OPS["2" if user == "1" else "1"]
    other_rows = [theirs[key][0] for key in STORED]
    return [
        Step(
            "01",
            "configure from the stack outputs",
            ["configure", "--stack", stack, "--region", region, "--profile", profile],
            0,
            ["Configuration saved"],
        ),
        Step("02", "history before login is refused", ["history"], 1, ["not signed in"]),
        Step("03", f"sign in as user {user}", ["login"], 0, ["Signed in."], login_as=email),
        Step("04", f"whoami shows user {user}", ["whoami"], 0, [f"email: {email}", "sub: "]),
        Step(
            "05",
            "divide",
            ["compute", mine["div"][0]],
            0,
            [mine["div"][1], "txId: "],
            capture="div",
        ),
        Step(
            "06",
            "add with decimals",
            ["compute", mine["add"][0]],
            0,
            [mine["add"][1], "txId: "],
            capture="add",
        ),
        Step(
            "07",
            "multiply",
            ["compute", mine["mul"][0]],
            0,
            [mine["mul"][1], "txId: "],
            capture="mul",
        ),
        Step(
            "08",
            "subtract to a negative",
            ["compute", mine["sub"][0]],
            0,
            [mine["sub"][1], "txId: "],
            capture="sub",
        ),
        Step(
            "09",
            "divide by zero is a business error",
            ["compute", mine["dbz"][0]],
            2,
            ["DIVIDE_BY_ZERO", "txId: "],
            capture="dbz",
        ),
        Step("10", "invalid expression is rejected locally", ["compute", "abc"], 1, ["error:"]),
        Step(
            "11",
            "retry with the same txId returns the same result",
            ["compute", mine["div"][0], "--tx-id", "{tx:div}"],
            0,
            [mine["div"][1], "txId: {tx:div}"],
        ),
        Step(
            "12",
            "same txId with another payload is a conflict",
            ["compute", mine["conflict"][0], "--tx-id", "{tx:div}"],
            1,
            ["already used with a different payload"],
        ),
        Step(
            "13",
            "history since the start lists my calculations once and none of the other user",
            ["history", "--since", started_iso],
            0,
            [*(mine[key][0] for key in STORED), mine["dbz"][0], "DIVIDE_BY_ZERO"],
            absent=[mine["conflict"][0], *other_rows],
        ),
        Step(
            "14",
            "history --last 3 shows the newest first",
            ["history", "--last", "3"],
            0,
            [mine["dbz"][0], mine["sub"][0], mine["mul"][0]],
            absent=[mine["add"][0], *other_rows],
        ),
        Step("15", f"sign out user {user}", ["logout"], 0, ["Signed out."]),
        Step("16", "compute after logout is refused", ["compute", "1 + 1"], 1, ["not signed in"]),
    ]


# Session mode: the lines typed into `calc session`. None as the expected output means "invalid input".
INVALID_INPUT = "abc"


def build_script(user: str) -> list[tuple[str, str | None]]:
    """Lines typed into `calc session` for the user: five operations (the last one divides by zero), then an invalid one.

    Each item is (typed line, plain output line that must appear); None means the local parse error is expected and
    nothing must be sent.
    """
    mine = USER_OPS[user]
    return [*((mine[key][0], mine[key][1]) for key in OPERATION_NAMES), (INVALID_INPUT, None)]


def build_session_steps(
    user: str, stack: str, region: str, profile: str, started_iso: str
) -> list[Step]:
    """Scenario of one user console in session mode (user "1" or "2")."""
    email = USER_1 if user == "1" else USER_2
    mine, theirs = USER_OPS[user], USER_OPS["2" if user == "1" else "1"]
    other_rows = [theirs[key][0] for key in OPERATION_NAMES]
    return [
        Step(
            "01",
            "configure from the stack outputs",
            ["configure", "--stack", stack, "--region", region, "--profile", profile],
            0,
            ["Configuration saved"],
        ),
        Step("02", f"sign in as user {user}", ["login"], 0, ["Signed in."], login_as=email),
        Step(
            "03",
            "read the identity from the token (sub is not shown)",
            [],
            0,
            kind="identity",
            user=user,
        ),
        Step(
            "04",
            "live session: five operations and one invalid input",
            ["session"],
            0,
            ["Connected"],
            kind="session",
            user=user,
        ),
        Step(
            "05",
            "history since the start lists the five operations and none of the other user",
            ["history", "--since", started_iso],
            0,
            [*(mine[key][0] for key in OPERATION_NAMES), "DIVIDE_BY_ZERO"],
            absent=other_rows,
        ),
        Step("06", f"sign out user {user}", ["logout"], 0, ["Signed out."]),
    ]


def make_deps(session: Session, home: CalcHome, email: str, **extra: Any) -> Dependencies:
    """The real application's dependencies; only the prompts are answered from the secrets file."""
    return Dependencies(
        home=home,
        prompt_email=lambda: email,
        prompt_password=lambda: session.secrets[email],
        **extra,
    )


def check_chunk(lines: list[OutputLine], expected: str | None) -> tuple[str, int, list[str]]:
    """Check the output of one typed line; return (txId, printed_at_ms, problems)."""
    texts = [line.text for line in lines]
    sent = [(line, TX_ID.fullmatch(line.text)) for line in lines]
    sent = [(line, match) for line, match in sent if match]
    tx_id = sent[0][1].group(1) if sent else ""
    printed_at = sent[0][0].at_ms if sent else 0
    if expected is None:
        problems = (
            []
            if any(text.startswith("error:") for text in texts)
            else ["local parse error not printed"]
        )
        if sent:
            problems.append("the invalid input was sent to the service")
        return tx_id, printed_at, problems
    problems = [] if expected in texts else [f"missing result line {expected!r}"]
    if not sent:
        problems.append("missing txId line")
    return tx_id, printed_at, problems


def run_live_session(step: Step, session: Session, runner: CliRunner, home: CalcHome) -> bool:
    """Run `calc session` with the scenario lines; check every reply and record txIds with their print time."""
    script = build_script(step.user)
    email = USER_1 if step.user == "1" else USER_2
    tee = LiveTee(sys.stdout)
    console = Console(file=tee, force_terminal=True, highlight=False)
    state: dict[str, Any] = {"index": 0, "mark": 0}
    problems: list[str] = []

    def finish_chunk() -> None:
        index = state["index"] - 1
        if index < 0:
            return
        typed, expected = script[index]
        tx_id, printed_at, found = check_chunk(tee.lines[state["mark"] :], expected)
        problems.extend(f"{typed!r}: {item}" for item in found)
        if expected is not None:
            session.operations.append(
                {
                    "expression": typed,
                    "tx_id": tx_id,
                    "printed_at_ms": printed_at,
                    "expected": expected,
                    "passed": not found,
                }
            )
            if tx_id:
                session.tx_ids[OPERATION_NAMES[index]] = tx_id

    def read_line() -> str:
        finish_chunk()
        time.sleep(random.uniform(*session.pause))
        if state["index"] >= len(script):
            state["index"] += 1
            tee.write("> exit\n")
            return "exit"
        typed = script[state["index"]][0]
        tee.write(f"> {typed}\n")
        state["index"] += 1
        state["mark"] = tee.mark()
        return typed

    deps = make_deps(session, home, email, read_line=read_line, out=console, err=console)
    started = time.monotonic()
    result = runner.invoke(create_app(deps), step.args)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    session.transcript.extend(line.text for line in tee.lines)
    crash = ""
    if result.exception is not None and not isinstance(result.exception, SystemExit):
        crash = f"{type(result.exception).__name__}: {result.exception}"[:300]
        session.show(f"unhandled exception in the CLI: {crash}", RED)
    if not any(line.text.startswith("Connected") for line in tee.lines):
        problems.append("missing 'Connected'")
    if state["index"] <= len(script):
        problems.append("the scenario did not reach its last line")
    passed = result.exit_code == step.exit_code and not problems and not crash
    verdict = "PASS" if passed else "FAIL"
    session.show(
        f"exit code {result.exit_code} (expected {step.exit_code}) {verdict} {elapsed_ms} ms",
        GREEN if passed else RED,
    )
    session.log(
        step.number,
        "calc session",
        f"{verdict.lower()} exit {result.exit_code}",
        f"{'; '.join(problems) or 'all replies as expected'}; {elapsed_ms} ms; "
        f"{len(session.operations)} operations with txId",
    )
    session.results.append(
        {
            "step": step.number,
            "title": step.title,
            "command": "calc session",
            "exit_code": result.exit_code,
            "expected_exit_code": step.exit_code,
            "missing": problems,
            "unexpected": [],
            "passed": passed,
            "duration_ms": elapsed_ms,
            "user": email,
            "unhandled_exception": crash or None,
        }
    )
    return passed


def run_identity_step(step: Step, session: Session, home: CalcHome) -> bool:
    """Keep the first 8 characters of the sub of the signed-in user, read from the token without showing the sub."""
    email = USER_1 if step.user == "1" else USER_2
    session.show()
    session.show(f"# {step.number} {step.title}", DIM)
    try:
        token_email, sub = auth.identity_from_token(auth.load_tokens(home).id_token)
    except Exception as error:  # noqa: BLE001 - any failure to read the token fails the step
        token_email, sub = "", ""
        session.show(f"cannot read the identity: {type(error).__name__}", RED)
    passed = token_email == email and len(sub) >= 8
    session.sub_prefix = sub[:8] if passed else ""
    verdict = "PASS" if passed else "FAIL"
    session.show(
        f"email {token_email or '?'}; sub prefix kept: {session.sub_prefix or '-'} {verdict}",
        GREEN if passed else RED,
    )
    session.log(
        step.number,
        "identity from the token",
        verdict.lower(),
        f"email {token_email or '-'}; sub prefix {session.sub_prefix or '-'}",
    )
    session.results.append(
        {
            "step": step.number,
            "title": step.title,
            "command": "identity from the token",
            "exit_code": 0,
            "expected_exit_code": 0,
            "missing": [] if passed else ["identity"],
            "unexpected": [],
            "passed": passed,
            "duration_ms": 0,
            "user": email,
            "unhandled_exception": None,
        }
    )
    return passed


def resolve(text: str, tx_ids: dict[str, str]) -> str:
    """Replace {tx:<name>} with the captured txId."""
    return re.sub(r"\{tx:(\w+)\}", lambda match: tx_ids.get(match.group(1), "<missing txId>"), text)


def run_step(step: Step, session: Session, runner: CliRunner, home: CalcHome) -> bool:
    """Run one command, show it, check it and record the result."""
    if step.kind == "identity":
        return run_identity_step(step, session, home)
    args = [resolve(item, session.tx_ids) for item in step.args]
    shown = "calc " + " ".join(f'"{item}"' if " " in item else item for item in args)
    session.show()
    session.show(f"# {step.number} {step.title}", DIM)
    session.show(f"$ {shown}", BOLD + CYAN)
    email = step.login_as or session.current_user
    if step.kind == "session":
        return run_live_session(step, session, runner, home)
    if step.login_as:
        session.current_user = step.login_as
        session.show(f"Email: {email}")
        session.show("Password: ********")
    started = time.monotonic()
    result = runner.invoke(create_app(make_deps(session, home, email)), args)
    elapsed_ms = round((time.monotonic() - started) * 1000)
    shown_output = result.output.rstrip()
    for line in shown_output.splitlines():
        session.show(line)
    output = ANSI.sub("", shown_output)
    crash = ""
    if result.exception is not None and not isinstance(result.exception, SystemExit):
        crash = f"{type(result.exception).__name__}: {result.exception}"[:300]
        session.show(f"unhandled exception in the CLI: {crash}", RED)
    expected = [resolve(item, session.tx_ids) for item in step.contains]
    missing = [item for item in expected if item not in output]
    present = [item for item in step.absent if item in output]
    passed = result.exit_code == step.exit_code and not missing and not present and not crash
    if step.capture and passed:
        match = TX_ID.search(output)
        if match:
            session.tx_ids[step.capture] = match.group(1)
        else:
            passed, missing = False, [*missing, "txId: <uuid>"]
    if step.number == "13" and passed:
        div = session.tx_ids.get("div", "")
        passed = (
            output.count(session.retried_expression) == 1
        )  # the retry of step 11 must not add a row
        if not passed:
            missing = [f"exactly one row for txId {div} (idempotent retry)"]
    verdict = "PASS" if passed else "FAIL"
    session.show(
        f"exit code {result.exit_code} (expected {step.exit_code}) {verdict} {elapsed_ms} ms",
        GREEN if passed else RED,
    )
    detail = f"expected exit {step.exit_code}"
    if missing:
        detail += f"; missing {missing}"
    if present:
        detail += f"; unexpected {present}"
    if crash:
        detail += f"; unhandled exception {crash}"
    tx_id = session.tx_ids.get(step.capture, "") if step.capture else ""
    session.log(
        step.number,
        shown,
        f"{verdict.lower()} exit {result.exit_code}",
        f"{detail}; {elapsed_ms} ms" + (f"; txId {tx_id}" if tx_id else ""),
    )
    session.results.append(
        {
            "step": step.number,
            "title": step.title,
            "command": shown,
            "exit_code": result.exit_code,
            "expected_exit_code": step.exit_code,
            "missing": missing,
            "unexpected": present,
            "passed": passed,
            "duration_ms": elapsed_ms,
            "user": email,
            "unhandled_exception": crash or None,
        }
    )
    return passed


def wait_for_file(path: Path, timeout: float) -> bool:
    """Poll until the file exists; False when the timeout passes first."""
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scripted end-to-end session of the calc CLI.")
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
        "--pause", default="2.0-4.0", help="random pause between steps, MIN-MAX seconds"
    )
    parser.add_argument(
        "--hold", type=float, default=15.0, help="seconds the summary stays on screen"
    )
    parser.add_argument(
        "--user",
        choices=["both", "1", "2"],
        default="both",
        help="both: one console, user 1 then user 2; 1 or 2: parallel mode, one console per user",
    )
    parser.add_argument(
        "--start-at",
        type=float,
        default=0.0,
        help="epoch seconds; parallel consoles wait for it so both start together",
    )
    parser.add_argument(
        "--wait-file",
        type=Path,
        default=None,
        help="wait until this file exists (the monitor creates it) before starting",
    )
    parser.add_argument(
        "--window",
        choices=["none", "left", "center", "right"],
        default="none",
        help="move this console to its part of the main screen (halves, or thirds in session mode)",
    )
    parser.add_argument(
        "--mode",
        choices=["graphql", "session"],
        default="graphql",
        help="graphql: the compute scenario; session: live `calc session` (needs --user 1 or 2)",
    )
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
    if USER_1 not in secrets or USER_2 not in secrets:
        print(f"{args.secrets_file} lacks one of the two test users", file=sys.stderr)
        return 2
    if args.mode == "session" and args.user == "both":
        print("--mode session needs --user 1 or 2", file=sys.stderr)
        return 2
    utf8_stdout()
    place_console(args.window, 3 if args.mode == "session" else 2)
    low, high = (float(item) for item in args.pause.split("-"))
    session = Session(args.run_dir, secrets, (low, high))
    if args.user == "2":
        session.current_user = USER_2
    if args.user != "both":
        session.retried_expression = USER_OPS[args.user]["div"][0]
    args.run_dir.mkdir(parents=True, exist_ok=True)
    if args.wait_file:
        print(f"waiting for the monitor ({args.wait_file.name})", flush=True)
        if not wait_for_file(args.wait_file, WAIT_FILE_TIMEOUT_SECONDS):
            print("the monitor never became ready; nothing was run", file=sys.stderr)
            return 2
        started_at = datetime.now(UTC).replace(microsecond=0)
    elif args.start_at:
        print(
            f"waiting for the synchronized start ({max(args.start_at - time.time(), 0):.0f} s)",
            flush=True,
        )
        time.sleep(max(args.start_at - time.time(), 0))
        started_at = datetime.fromtimestamp(args.start_at, UTC).replace(microsecond=0)
    else:
        started_at = datetime.now(UTC).replace(microsecond=0)
    # Five seconds of margin for clock skew between this computer and the service.
    started_iso = (started_at - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    home_dir = Path(tempfile.mkdtemp(prefix="calc-e2e-home-"))
    home = CalcHome(home_dir)
    runner = CliRunner()
    if args.user == "both":
        steps = build_steps(args.stack, args.region, args.profile, started_iso)
    elif args.mode == "session":
        steps = build_session_steps(args.user, args.stack, args.region, args.profile, started_iso)
    else:
        steps = build_user_steps(args.user, args.stack, args.region, args.profile, started_iso)
    who = (
        "users 1 and 2 in sequence"
        if args.user == "both"
        else f"user {args.user} ({args.mode} mode)"
    )
    session.show(
        f"calc CLI e2e - {who} - stack {args.stack} ({args.region}) - started {started_iso}", BOLD
    )
    session.log(
        "00",
        "start driver",
        "ok",
        f"{who}; stack {args.stack} region {args.region} steps {len(steps)}",
    )
    aborted: Step | None = None
    try:
        for step in steps:
            if not run_step(step, session, runner, home):
                aborted = step
                break
            time.sleep(random.uniform(*session.pause))
    finally:
        if aborted:
            session.log("ABORT", f"step {aborted.number}", "fail", aborted.title)
            runner.invoke(create_app(Dependencies(home=home)), ["logout"])
        shutil.rmtree(home_dir, ignore_errors=True)
    ended_at = datetime.now(UTC).replace(microsecond=0)
    passed = sum(1 for item in session.results if item["passed"])
    summary = (
        f"RESULT: {'PASS' if aborted is None else 'FAIL at step ' + aborted.number} - {passed}/{len(steps)} "
        f"steps passed - {int((ended_at - started_at).total_seconds())} s"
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
                "user": args.user,
                "mode": args.mode,
                "started_at": started_iso,
                "ended_at": ended_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "passed": aborted is None,
                "aborted_at_step": aborted.number if aborted else None,
                "tx_ids": session.tx_ids,
                "sub_prefix": session.sub_prefix,
                "operations": session.operations,
                "steps": session.results,
            },
            indent=2,
        ).encode("utf-8")
    )
    time.sleep(max(args.hold, 0))
    return 0 if aborted is None else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
