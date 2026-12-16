"""Check the three consoles of the live-operations end-to-end test.

Usage:
    python scripts/e2e/verify_three_consoles.py --run-dir <run folder> [--p95-limit 3.0]

Reads console-1/results.json, console-2/results.json (written by cli_driver.py --mode session) and
console-ops/results.json (written by ops_driver.py) and checks:
    - every console passed its own steps;
    - every txId of each user appears in exactly one monitor operation line, with that user's 8-character sub prefix
      and the transport websocket (missing txIds are named, with the user);
    - no operation is printed twice by the monitor;
    - each user has one connected and one disconnected line;
    - latency per txId (monitor arrival minus the time the user's console printed the txId) has p95 under the limit.
Writes <run folder>/verify.json and prints a short summary. Only txIds and 8-character sub prefixes are handled.

Exit codes: 0 pass, 1 a check failed, 2 a results file is missing or unreadable.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Any

P95_LIMIT_SECONDS = 3.0
USER_CONSOLES = ("console-1", "console-2")
OPS_CONSOLE = "console-ops"


def percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile of a non-empty list."""
    ordered = sorted(values)
    return ordered[max(math.ceil(fraction * len(ordered)) - 1, 0)]


def verify(
    users: dict[str, dict[str, Any]], ops: dict[str, Any], p95_limit: float = P95_LIMIT_SECONDS
) -> dict[str, Any]:
    """Compare the user consoles' results with the monitor's results; returns the verify.json content."""
    events = ops.get("events", [])
    operation_events = [item for item in events if item.get("kind") == "operation"]
    printed = Counter(item["tx_id"] for item in operation_events)
    arrival = {item["tx_id"]: item["arrived_at_ms"] for item in operation_events}
    per_user: dict[str, Any] = {}
    latencies: list[float] = []
    for name, result in users.items():
        prefix = result.get("sub_prefix", "")
        sent = [item for item in result.get("operations", []) if item.get("tx_id")]
        by_tx = {item["tx_id"]: item for item in operation_events}
        missing = [item["tx_id"] for item in sent if item["tx_id"] not in by_tx]
        wrong_user = [
            item["tx_id"]
            for item in sent
            if item["tx_id"] in by_tx and by_tx[item["tx_id"]]["user"] != prefix
        ]
        wrong_transport = [
            item["tx_id"]
            for item in sent
            if item["tx_id"] in by_tx and by_tx[item["tx_id"]]["transport"] != "websocket"
        ]
        states = Counter(
            item["state"]
            for item in events
            if item.get("kind") == "session" and item["user"] == prefix
        )
        for item in sent:
            if item["tx_id"] in arrival and item.get("printed_at_ms"):
                latencies.append((arrival[item["tx_id"]] - item["printed_at_ms"]) / 1000)
        per_user[name] = {
            "sub_prefix": prefix,
            "operations_expected": 5,
            "operations_with_txid": len(sent),
            "missing_tx_ids": missing,
            "wrong_user": wrong_user,
            "wrong_transport": wrong_transport,
            "connected_lines": states["connected"],
            "disconnected_lines": states["disconnected"],
        }
    duplicates = sorted(tx for tx, count in printed.items() if count > 1)
    p95 = percentile(latencies, 0.95) if latencies else None
    checks = {
        "the three consoles passed their own steps": all(
            item.get("passed") for item in (*users.values(), ops)
        ),
        "every user has a sub prefix and five operations with txId": all(
            item["sub_prefix"] and item["operations_with_txid"] == item["operations_expected"]
            for item in per_user.values()
        ),
        "every user txId is in a monitor operation line": not any(
            item["missing_tx_ids"] for item in per_user.values()
        ),
        "each monitor line has the right truncated user": not any(
            item["wrong_user"] for item in per_user.values()
        ),
        "each monitor line has transport websocket": not any(
            item["wrong_transport"] for item in per_user.values()
        ),
        "no operation is printed twice": not duplicates,
        "each user has one connected and one disconnected line": all(
            item["connected_lines"] == 1 and item["disconnected_lines"] == 1
            for item in per_user.values()
        ),
        f"latency p95 under {p95_limit:g} s": p95 is not None and p95 < p95_limit,
    }
    return {
        "users": per_user,
        "duplicate_tx_ids": duplicates,
        "latency_seconds": {
            "samples": len(latencies),
            "p95": p95,
            "max": max(latencies) if latencies else None,
            "min": min(latencies) if latencies else None,
        },
        "checks": checks,
        "passed": all(checks.values()),
    }


def load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the three consoles of the live-operations e2e test."
    )
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--p95-limit", type=float, default=P95_LIMIT_SECONDS)
    args = parser.parse_args(argv)
    try:
        users = {name: load(args.run_dir / name / "results.json") for name in USER_CONSOLES}
        ops = load(args.run_dir / OPS_CONSOLE / "results.json")
    except (OSError, ValueError) as error:
        print(f"cannot read the results of the consoles: {type(error).__name__}", file=sys.stderr)
        return 2
    report = verify(users, ops, args.p95_limit)
    (args.run_dir / "verify.json").write_bytes(json.dumps(report, indent=2).encode("utf-8"))
    for check, ok in report["checks"].items():
        print(f"{'PASS' if ok else 'FAIL'}  {check}")
    for name, item in report["users"].items():
        if item["missing_tx_ids"]:
            print(f"missing in the monitor ({name}): {', '.join(item['missing_tx_ids'])}")
    latency = report["latency_seconds"]
    if latency["p95"] is not None:
        print(
            f"latency over {latency['samples']} operations: p95 {latency['p95']:.2f} s, max {latency['max']:.2f} s"
        )
    print(f"RESULT: {'PASS' if report['passed'] else 'FAIL'}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
