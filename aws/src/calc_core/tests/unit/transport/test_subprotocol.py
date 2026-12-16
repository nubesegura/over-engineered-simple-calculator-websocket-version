import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from n12_rows import ROWS, Row

from calc_core.transport.subprotocol import (
    ECHO_HEADERS,
    MARKER,
    SubprotocolVerdict,
    parse_offered_subprotocols,
)


@pytest.mark.parametrize("row", ROWS, ids=[row.case for row in ROWS])
def test_n12_table(row: Row) -> None:
    offered = parse_offered_subprotocols({"Sec-WebSocket-Protocol": row.value})

    assert offered.present is True
    assert offered.marker_offered is row.marker_offered
    assert offered.verdict.value == row.verdict
    assert offered.token == row.token


@pytest.mark.parametrize("name", ["sec-websocket-protocol", "SEC-WEBSOCKET-PROTOCOL", "Sec-Websocket-Protocol"])
def test_header_name_is_case_insensitive(name: str) -> None:
    offered = parse_offered_subprotocols({name: f"{MARKER}, token.abc"})

    assert offered.verdict is SubprotocolVerdict.OK
    assert offered.token == "abc"  # noqa: S105 - a made-up value


@pytest.mark.parametrize("headers", [None, {}, {"Host": "example.com"}, "not-a-mapping", ["Authorization"]])
def test_absent_header_is_not_present(headers: Any) -> None:
    offered = parse_offered_subprotocols(headers)

    assert offered.present is False
    assert offered.marker_offered is False
    assert offered.token is None
    assert offered.verdict is SubprotocolVerdict.ABSENT


@pytest.mark.parametrize("value", [None, 7, ["oecalc.v1", "token.abc"], b"oecalc.v1"])
def test_non_string_value_is_a_bad_subprotocol(value: object) -> None:
    headers: Mapping[str, Any] = {"Sec-WebSocket-Protocol": value}
    offered = parse_offered_subprotocols(headers)

    assert offered.present is True
    assert offered.marker_offered is False
    assert offered.verdict is SubprotocolVerdict.BAD_SUBPROTOCOL


def test_the_echo_header_carries_only_the_marker() -> None:
    assert ECHO_HEADERS == {"Sec-WebSocket-Protocol": "oecalc.v1"}


def test_the_result_never_prints_the_token() -> None:
    canary = "canary.token-value"
    offered = parse_offered_subprotocols({"Sec-WebSocket-Protocol": f"oecalc.v1, token.{canary}"})

    assert offered.token == canary
    assert canary not in repr(offered)
    assert canary not in str(offered)
    assert f"{offered}" == str(offered)


@pytest.mark.parametrize("value", ["\x1coecalc.v1", "\x1f oecalc.v1", "oecalc.v1\x1e"])
def test_only_space_and_tab_pad_an_entry(value: str) -> None:
    offered = parse_offered_subprotocols({"Sec-WebSocket-Protocol": value})

    assert offered.marker_offered is False
    assert offered.verdict is SubprotocolVerdict.BAD_SUBPROTOCOL


@pytest.mark.parametrize("name", ["auth_e2e_checks.py", "ws_shared_smoke.py"])
def test_the_e2e_scripts_keep_the_literal_of_the_marker(name: str) -> None:
    # The e2e scripts cannot import calc_core in their CI job, so they repeat the literal; this keeps them equal.
    script = next(p for p in Path(__file__).resolve().parents if (p / "scripts" / "e2e" / name).exists())
    source = (script / "scripts" / "e2e" / name).read_text(encoding="utf-8")
    match = re.search(r'^WS_SUBPROTOCOL = "([^"]+)"$', source, re.MULTILINE)

    assert match is not None
    assert match.group(1) == MARKER
