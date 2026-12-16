"""Offline checks of the three-console e2e tooling: scenario, window slots, monitor line parsing, verify logic.

Run: python -m pytest scripts/e2e/tests -q  (needs calc_cli installed, no AWS).
"""

from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cli_driver
import ops_driver
import verify_three_consoles as verify
from e2e_console import LiveTee, OutputLine, window_rect

SUB_1, SUB_2 = "aaaaaaaa", "bbbbbbbb"


def test_windows_are_thirds_of_the_screen() -> None:
    rects = [window_rect(name, 1920, 1080) for name in ("left", "center", "right")]
    assert rects == [(0, 0, 640, 1032), (640, 0, 640, 1032), (1280, 0, 640, 1032)]
    assert window_rect("right", 1000, 600)[2] == 334  # the right console takes the remainder
    assert window_rect("none", 1920, 1080) is None
    assert window_rect("right", 1920, 1080, columns=2) == (960, 0, 960, 1032)


def test_script_has_five_operations_and_one_invalid_input() -> None:
    first, second = cli_driver.build_script("1"), cli_driver.build_script("2")
    assert [item[0] for item in first] == ["10 / 2", "7 + 3.5", "6 * 7", "1 - 4", "8 / 0", "abc"]
    assert [item[0] for item in second] == ["9 / 4", "2 + 2.5", "5 * 5", "3 - 10", "4 / 0", "abc"]
    assert first[4][1] == "DIVIDE_BY_ZERO" and first[5][1] is None


def test_session_steps_order() -> None:
    steps = cli_driver.build_session_steps(
        "2", "stack", "us-east-2", "profile", "2026-01-01T00:00:00Z"
    )
    assert [step.kind for step in steps] == ["cli", "cli", "identity", "session", "cli", "cli"]
    history = steps[4]
    assert "4 / 0" in history.contains and "8 / 0" in history.absent


def test_check_chunk() -> None:
    tx = "3f0c1a2b-0000-4000-8000-000000000001"
    lines = [OutputLine(5, "10.5"), OutputLine(1234, f"txId: {tx}")]
    assert cli_driver.check_chunk(lines, "10.5") == (tx, 1234, [])
    assert cli_driver.check_chunk(lines, "42")[2] == ["missing result line '42'"]
    assert cli_driver.check_chunk([OutputLine(1, "error: not a valid expression")], None)[2] == []
    assert cli_driver.check_chunk(lines, None)[2]  # a txId after an invalid input means it was sent


def test_live_tee_stamps_each_complete_line() -> None:
    target = io.StringIO()
    tee = LiveTee(target)
    tee.write("\x1b[32mhello\x1b[0m wor")
    assert tee.lines == []
    tee.write("ld\nnext\n")
    assert [line.text for line in tee.lines] == ["hello world", "next"]
    assert target.getvalue().startswith("\x1b[32mhello")  # the console still gets the colours
    assert all(line.at_ms > 0 for line in tee.lines)


def test_monitor_lines_are_parsed() -> None:
    tx = "3f0c1a2b-0000-4000-8000-000000000001"
    op = ops_driver.parse_event(OutputLine(9, f"12:00:01 {SUB_1}… websocket 10 / 2 = 5 txId {tx}"))
    assert op and op["kind"] == "operation" and op["user"] == SUB_1 and op["tx_id"] == tx
    state = ops_driver.parse_event(OutputLine(9, f"12:00:00 {SUB_2}… connected"))
    assert state and state["state"] == "connected" and state["user"] == SUB_2
    assert ops_driver.parse_event(OutputLine(9, "Watching /ops/*")) is None


def _tx(number: int) -> str:
    return f"3f0c1a2b-0000-4000-8000-{number:012d}"


def _user_result(prefix: str, base: int, start_ms: int) -> dict[str, Any]:
    operations = [
        {
            "expression": f"op{i}",
            "tx_id": _tx(base + i),
            "printed_at_ms": start_ms + i * 1000,
            "passed": True,
        }
        for i in range(5)
    ]
    return {"passed": True, "sub_prefix": prefix, "operations": operations}


def _ops_result(start_ms: int, delay_ms: int = 300) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    for prefix, base in ((SUB_1, 100), (SUB_2, 200)):
        events.append(
            {
                "kind": "session",
                "user": prefix,
                "state": "connected",
                "arrived_at_ms": start_ms - 5000,
            }
        )
        events.extend(
            {
                "kind": "operation",
                "user": prefix,
                "transport": "websocket",
                "tx_id": _tx(base + i),
                "arrived_at_ms": start_ms + i * 1000 + delay_ms,
            }
            for i in range(5)
        )
        events.append(
            {
                "kind": "session",
                "user": prefix,
                "state": "disconnected",
                "arrived_at_ms": start_ms + 9000,
            }
        )
    return {"passed": True, "events": events}


def _verify(ops: dict[str, Any]) -> dict[str, Any]:
    users = {
        "console-1": _user_result(SUB_1, 100, 1_000_000),
        "console-2": _user_result(SUB_2, 200, 1_000_000),
    }
    return verify.verify(users, ops)


def test_verify_passes() -> None:
    report = _verify(_ops_result(1_000_000))
    assert report["passed"], report["checks"]
    assert report["latency_seconds"]["p95"] == pytest.approx(0.3)


def test_verify_names_missing_and_duplicate_tx_ids() -> None:
    ops = _ops_result(1_000_000)
    gone = _tx(103)
    ops["events"] = [item for item in ops["events"] if item.get("tx_id") != gone]
    ops["events"].append(dict(ops["events"][3]))  # the same operation printed twice
    report = _verify(ops)
    assert not report["passed"]
    assert report["users"]["console-1"]["missing_tx_ids"] == [gone]
    assert report["duplicate_tx_ids"] == [ops["events"][3]["tx_id"]]


def test_verify_detects_wrong_user_missing_disconnect_and_slow_delivery() -> None:
    ops = _ops_result(1_000_000)
    ops["events"][1]["user"] = "cccccccc"
    ops["events"] = [
        e for e in ops["events"] if not (e.get("state") == "disconnected" and e["user"] == SUB_2)
    ]
    report = _verify(ops)
    assert report["users"]["console-1"]["wrong_user"] == [_tx(100)]
    assert report["users"]["console-2"]["disconnected_lines"] == 0
    assert not _verify(_ops_result(1_000_000, delay_ms=4000))["checks"]["latency p95 under 3 s"]


def test_verify_main_writes_report(tmp_path: Path) -> None:
    for name, data in (
        ("console-1", _user_result(SUB_1, 100, 1_000_000)),
        ("console-2", _user_result(SUB_2, 200, 1_000_000)),
        ("console-ops", _ops_result(1_000_000)),
    ):
        (tmp_path / name).mkdir()
        (tmp_path / name / "results.json").write_text(json.dumps(data), encoding="utf-8")
    assert verify.main(["--run-dir", str(tmp_path)]) == 0
    assert json.loads((tmp_path / "verify.json").read_text(encoding="utf-8"))["passed"] is True
    assert verify.main(["--run-dir", str(tmp_path / "missing")]) == 2


def test_live_session_with_fake_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The real `calc session` fed by the scenario: five replies with txId and the local parse error."""
    from calc_cli.common.config import CalcHome, Config, save_config
    from typer.testing import CliRunner

    home = CalcHome(tmp_path)
    save_config(
        home,
        Config(
            "us-east-2",
            "pool",
            "client",
            "https://example.invalid/graphql",
            websocket_url="wss://example.invalid/prod",
        ),
    )
    home.tokens_path.write_text(
        json.dumps(
            {
                "id_token": "x.y.z",
                "access_token": "a",
                "refresh_token": "r",
                "expires_at": time.time() + 3600,
            }
        ),
        encoding="utf-8",
    )

    class Connection:
        def __init__(self) -> None:
            self.inbox: list[str] = []

        def send(self, text: str) -> None:
            request = json.loads(text)
            a, b = float(request["a"]), float(request["b"])
            if request["op"] == "DIVIDE" and b == 0:
                calc = {"txId": request["txId"], "status": "ERROR", "errorCode": "DIVIDE_BY_ZERO"}
            else:
                value = {
                    "ADD": a + b,
                    "SUBTRACT": a - b,
                    "MULTIPLY": a * b,
                    "DIVIDE": a / b if b else 0,
                }[request["op"]]
                calc = {"txId": request["txId"], "status": "OK", "result": value}
            self.inbox.append(json.dumps({"type": "result", "calculation": calc}))

        def recv(self, timeout: float) -> str:
            return self.inbox.pop(0)

        def close(self) -> None:
            pass

    class Connector:
        def connect(self, url: str, id_token: str) -> Connection:
            return Connection()

    real_make_deps = cli_driver.make_deps
    monkeypatch.setattr(
        cli_driver,
        "make_deps",
        lambda session, home, email, **extra: real_make_deps(
            session, home, email, ws_connector=Connector(), **extra
        ),
    )
    session = cli_driver.Session(tmp_path, {}, (0.0, 0.0))
    step = cli_driver.build_session_steps("1", "s", "us-east-2", "p", "2026-01-01T00:00:00Z")[3]
    assert cli_driver.run_live_session(step, session, CliRunner(), home)
    assert [item["expression"] for item in session.operations] == [
        "10 / 2",
        "7 + 3.5",
        "6 * 7",
        "1 - 4",
        "8 / 0",
    ]
    assert all(item["tx_id"] and item["printed_at_ms"] for item in session.operations)
    assert "> abc" in session.transcript and "> exit" in session.transcript
