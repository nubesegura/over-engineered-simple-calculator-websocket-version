from calc_cli.common.output import format_number, redact


def test_redact_hides_sensitive_keys_and_jwt_strings() -> None:
    value = {"headers": {"Authorization": "x"}, "note": "eyJhbGciOi.eyJzdWIi.c2ln", "n": [1]}

    assert redact(value) == {
        "headers": {"Authorization": "<redacted>"},
        "note": "<redacted>",
        "n": [1],
    }


def test_format_number_drops_trailing_zeros() -> None:
    assert [format_number(v) for v in (5.0, 10.0, 7.5, 0.1)] == ["5", "10", "7.5", "0.1"]


def test_redact_hides_an_authorization_header_that_is_not_a_jwt() -> None:
    value = {"headers": {"authorization": "opaque-token-123", "x-correlation-id": "abc"}}

    assert redact(value) == {"headers": {"authorization": "<redacted>", "x-correlation-id": "abc"}}
