"""The N12 table: one row per `Sec-WebSocket-Protocol` value, shared by the parser and both functions.

Each row is (case id, header value, marker offered, verdict, token). The verdict is the code the
authorizer logs when it refuses; `ok` means the shape is accepted.
"""

from typing import NamedTuple

TOKEN = "header.payload.signature-1_2"  # noqa: S105 - a made-up value of the right shape
MAX_TOKEN = "a" * 8192


class Row(NamedTuple):
    case: str
    value: str
    marker_offered: bool
    verdict: str
    token: str | None


ROWS = [
    Row("marker_and_token", f"oecalc.v1, token.{TOKEN}", True, "ok", TOKEN),
    Row("token_first", f"token.{TOKEN}, oecalc.v1", True, "ok", TOKEN),
    Row("no_space", f"oecalc.v1,token.{TOKEN}", True, "ok", TOKEN),
    Row("extra_spaces", f"  oecalc.v1  ,   token.{TOKEN}  ", True, "ok", TOKEN),
    Row("token_at_ceiling", f"oecalc.v1, token.{MAX_TOKEN}", True, "ok", MAX_TOKEN),
    Row("marker_only", "oecalc.v1", True, "missing_token", None),
    Row("marker_only_padded", "  oecalc.v1 ", True, "missing_token", None),
    Row("token_only", f"token.{TOKEN}", False, "bad_subprotocol", None),
    Row("marker_twice", f"oecalc.v1, oecalc.v1, token.{TOKEN}", True, "bad_subprotocol", None),
    Row("marker_twice_only", "oecalc.v1, oecalc.v1", True, "bad_subprotocol", None),
    Row("two_tokens", f"oecalc.v1, token.{TOKEN}, token.{TOKEN}", True, "bad_subprotocol", None),
    Row("third_entry", f"oecalc.v1, token.{TOKEN}, chat", True, "bad_subprotocol", None),
    Row("events_protocol", f"oecalc.v1, token.{TOKEN}, aws-appsync-event-ws", True, "bad_subprotocol", None),
    Row("marker_with_other_only", "oecalc.v1, chat", True, "bad_subprotocol", None),
    Row("other_only", "chat", False, "bad_subprotocol", None),
    Row("marker_wrong_case", f"OECALC.V1, token.{TOKEN}", False, "bad_subprotocol", None),
    Row("marker_wrong_version", f"oecalc.v2, token.{TOKEN}", False, "bad_subprotocol", None),
    Row("token_prefix_wrong_case", f"oecalc.v1, Token.{TOKEN}", True, "bad_subprotocol", None),
    Row("empty_remainder", "oecalc.v1, token.", True, "bad_subprotocol", None),
    Row("bad_character_slash", "oecalc.v1, token.abc/def", True, "bad_subprotocol", None),
    Row("bad_character_equals", "oecalc.v1, token.abc=", True, "bad_subprotocol", None),
    Row("bad_character_inner_space", "oecalc.v1, token.abc def", True, "bad_subprotocol", None),
    Row("bad_character_non_ascii", "oecalc.v1, token.abcé", True, "bad_subprotocol", None),
    Row("over_ceiling", f"oecalc.v1, token.{MAX_TOKEN}a", True, "bad_subprotocol", None),
    Row("huge_value", "oecalc.v1, token." + "a" * 100_000, True, "bad_subprotocol", None),
    Row("empty_value", "", False, "bad_subprotocol", None),
    Row("only_commas", ",,", False, "bad_subprotocol", None),
    Row("empty_entry", f"oecalc.v1,, token.{TOKEN}", True, "bad_subprotocol", None),
]
