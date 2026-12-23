"""Offline checks of ws_shared_smoke.py with a fake WebSocket and a fake Cognito client (no AWS, no network).

Run: python -m pytest scripts/e2e/tests -q
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import runpy
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ws_shared_smoke as smoke

CLIENT_ID = "webpageclient00000000000"
OTHER_CLIENT_ID = "otherclient0000000000000"
CLIENT_SECRET = "client-secret-value"
PASSWORD = "Sup3r-secret-password"
VALID_TOKEN = "valid.id.token"
OTHER_TOKEN = "other-audience.id.token"
WS_URL = "wss://example.invalid/dev"


class FakeCognito:
    def __init__(self, fail: bool = False) -> None:
        self.calls: list[dict[str, Any]] = []
        self.fail = fail

    def initiate_auth(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError(f"NotAuthorized for {kwargs['AuthParameters']['PASSWORD']}")
        token = VALID_TOKEN if kwargs["ClientId"] == CLIENT_ID else OTHER_TOKEN
        return {"AuthenticationResult": {"IdToken": token}}


class FakeServer:
    """Behaves like the backend: result for the valid token, idempotent per txId, 403 for anything else."""

    def __init__(self, idempotent: bool = True, refuse_status: int = 403) -> None:
        self.idempotent = idempotent
        self.refuse_status = refuse_status
        self.urls: list[str] = []
        self.results: dict[str, dict[str, Any]] = {}
        self.counter = 0

    @contextmanager
    def connect(self, url: str) -> Iterator[Any]:
        self.urls.append(url)
        token = parse_qs(urlsplit(url).query)["token"][0]
        if token != VALID_TOKEN:
            raise smoke.Refused(self.refuse_status)
        yield _FakeSocket(self)


class _FakeSocket:
    def __init__(self, server: FakeServer) -> None:
        self.server = server
        self.reply = ""

    def send(self, message: str) -> None:
        request = json.loads(message)
        assert request["action"] == "calculate"
        tx_id = request["txId"]
        if not self.server.idempotent or tx_id not in self.server.results:
            self.server.counter += 1
            self.server.results[tx_id] = {
                "type": "result",
                "calculation": {
                    "txId": tx_id,
                    "result": 42.0,
                    "createdAt": f"t{self.server.counter}",
                },
            }
        self.reply = json.dumps(self.server.results[tx_id])

    def recv(self, timeout: float) -> str:
        assert timeout > 0
        return self.reply


class FakeSession:
    def __init__(self, cognito: FakeCognito) -> None:
        self.cognito = cognito
        self.secret_reads: list[str] = []

    def client(self, name: str) -> Any:
        if name == "cognito-idp":
            return self.cognito
        assert name == "secretsmanager"
        return _FakeSecrets(self.secret_reads)


class _FakeSecrets:
    def __init__(self, reads: list[str]) -> None:
        self.reads = reads

    def get_secret_value(self, SecretId: str) -> dict[str, str]:
        self.reads.append(SecretId)
        return {"SecretString": json.dumps({"clientSecret": CLIENT_SECRET})}


@pytest.fixture(autouse=True)
def password_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(smoke.PASSWORD_VARIABLE, PASSWORD)


def args(*extra: str) -> list[str]:
    return [
        "--client-id", CLIENT_ID, "--other-client-id", OTHER_CLIENT_ID,
        "--secret-id", "webpage-secret", "--ws-url", WS_URL, *extra,
    ]  # fmt: skip


def test_secret_hash_matches_the_cognito_definition() -> None:
    digest = hmac.new(b"s", b"userclient", hashlib.sha256).digest()
    assert smoke.secret_hash("user", "client", "s") == base64.b64encode(digest).decode()


def test_sign_in_sends_the_secret_hash_only_for_a_confidential_client() -> None:
    cognito = FakeCognito()

    assert smoke.sign_in(cognito, "u", PASSWORD, CLIENT_ID, CLIENT_SECRET) == VALID_TOKEN
    assert smoke.sign_in(cognito, "u", PASSWORD, OTHER_CLIENT_ID, None) == OTHER_TOKEN

    assert "SECRET_HASH" in cognito.calls[0]["AuthParameters"]
    assert "SECRET_HASH" not in cognito.calls[1]["AuthParameters"]
    assert cognito.calls[0]["AuthFlow"] == "USER_PASSWORD_AUTH"


@pytest.mark.parametrize(
    ("secret", "expected"),
    [('{"clientSecret": "abc"}', "abc"), ("plain-value\n", "plain-value")],
)
def test_parse_client_secret(secret: str, expected: str) -> None:
    assert smoke.parse_client_secret(secret, "clientSecret") == expected


def test_parse_client_secret_without_the_field_fails() -> None:
    with pytest.raises(SystemExit):
        smoke.parse_client_secret('{"other": "x"}', "clientSecret")


def test_token_is_url_encoded_in_the_query() -> None:
    assert smoke.token_url(WS_URL, "a+b/c=") == f"{WS_URL}?token=a%2Bb%2Fc%3D"


def test_all_checks_pass_against_a_correct_backend(capsys: pytest.CaptureFixture[str]) -> None:
    server = FakeServer()
    cognito = FakeCognito()

    code = smoke.main(args(), session=FakeSession(cognito), connector=server.connect)

    assert code == 0
    assert capsys.readouterr().out.splitlines() == [
        "PASS calculate and idempotent repeat",
        "PASS wrong audience refused",
    ]
    assert len(server.results) == 1  # one fresh txId, used twice


def test_the_audience_check_is_skipped_without_another_client(
    capsys: pytest.CaptureFixture[str],
) -> None:
    argv = ["--client-id", CLIENT_ID, "--secret-id", "webpage-secret", "--ws-url", WS_URL]

    code = smoke.main(argv, session=FakeSession(FakeCognito()), connector=FakeServer().connect)

    assert code == 0
    assert capsys.readouterr().out.splitlines() == [
        "SKIP wrong audience refused (no --other-client-id)",
        "PASS calculate and idempotent repeat",
    ]


def test_a_backend_that_recomputes_fails_the_idempotency_check(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = smoke.main(
        args(), session=FakeSession(FakeCognito()), connector=FakeServer(idempotent=False).connect
    )

    assert code == 1
    assert "FAIL calculate and idempotent repeat" in capsys.readouterr().out


@pytest.mark.parametrize(("status", "expected"), [(401, 0), (403, 0), (500, 1), (101, 1)])
def test_wrong_audience_needs_a_401_or_403(status: int, expected: int) -> None:
    server = FakeServer(refuse_status=status)

    assert (
        smoke.main(args(), session=FakeSession(FakeCognito()), connector=server.connect) == expected
    )


def test_a_backend_that_accepts_the_wrong_audience_fails() -> None:
    @contextmanager
    def accept_all(url: str) -> Iterator[Any]:
        yield _FakeSocket(FakeServer())

    assert smoke.check_refused(accept_all, WS_URL) == ["the connection was accepted"]


@pytest.mark.parametrize(
    "extra",
    [
        ["--env", "prod"],
        ["--stack", "stk-useast2-oecalc-ws-prod"],
        ["--ws-url", "wss://x.invalid/prod-stage-prod"],
        ["--ws-url", "wss://abc.execute-api.us-east-2.amazonaws.com/prod"],
        ["--env", "dev", "--ws-url", "wss://abc.execute-api.us-east-2.amazonaws.com/prod/"],
        ["--profile", "tf-local-admin-prod"],
        ["--stack", "some-other-stack"],
    ],
)
def test_prod_is_refused_before_any_call(extra: list[str]) -> None:
    cognito = FakeCognito()

    with pytest.raises(SystemExit, match="dev only"):
        smoke.main(args(*extra), session=FakeSession(cognito), connector=FakeServer().connect)
    assert cognito.calls == []


def test_password_comes_from_the_variable_without_prompting() -> None:
    def no_prompt(text: str) -> str:
        raise AssertionError("must not prompt")

    assert smoke.read_password(no_prompt) == PASSWORD


def test_password_falls_back_to_a_hidden_prompt_and_rejects_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(smoke.PASSWORD_VARIABLE, raising=False)

    assert smoke.read_password(lambda text: "typed") == "typed"
    with pytest.raises(SystemExit):
        smoke.read_password(lambda text: "")


def test_nothing_secret_is_printed_even_when_a_step_fails(
    capsys: pytest.CaptureFixture[str],
) -> None:
    ok = smoke.main(args(), session=FakeSession(FakeCognito()), connector=FakeServer().connect)
    failed = smoke.main(
        args(), session=FakeSession(FakeCognito(fail=True)), connector=FakeServer().connect
    )

    output = capsys.readouterr()
    assert (ok, failed) == (0, 1)
    assert "FAIL the smoke test stopped: RuntimeError" in output.out
    for secret in (PASSWORD, CLIENT_SECRET, VALID_TOKEN, OTHER_TOKEN):
        assert secret not in output.out + output.err


def test_a_stack_output_that_is_not_a_dev_stage_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    cognito = FakeCognito()
    monkeypatch.setattr(smoke, "stack_websocket_url", lambda session, stack: "wss://x.invalid/prod")

    with pytest.raises(SystemExit, match="not a dev stage"):
        smoke.main(args()[:-2], session=FakeSession(cognito), connector=FakeServer().connect)
    assert cognito.calls == []


def test_an_aws_error_code_is_printed_but_not_its_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    class AwsError(Exception):
        response: ClassVar[dict[str, Any]] = {
            "Error": {"Code": "AccessDeniedException", "Message": PASSWORD}
        }

    class Failing(FakeCognito):
        def initiate_auth(self, **kwargs: Any) -> dict[str, Any]:
            raise AwsError(PASSWORD)

    assert smoke.main(args(), session=FakeSession(Failing()), connector=FakeServer().connect) == 1
    output = capsys.readouterr().out
    assert "AwsError (AccessDeniedException)" in output
    assert PASSWORD not in output


CUSTOM_URL = "wss://wss.example.invalid"


def custom_args(*extra: str) -> list[str]:
    return ["--client-id", CLIENT_ID, "--secret-id", "webpage-secret", "--use-custom-url", *extra]


def test_use_custom_url_reads_the_custom_output_and_runs_the_checks(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    asked: list[tuple[str, str]] = []

    def output(session: Any, stack: str, key: str) -> str:
        asked.append((stack, key))
        return CUSTOM_URL

    monkeypatch.setattr(smoke, "stack_output", output)
    server = FakeServer()

    code = smoke.main(custom_args(), session=FakeSession(FakeCognito()), connector=server.connect)

    assert code == 0
    assert asked == [("stk-useast2-oecalc-ws-dev", "WebSocketCustomUrl")]
    assert all(url.startswith("wss://wss.example.invalid/?token=") for url in server.urls)
    assert "PASS calculate and idempotent repeat" in capsys.readouterr().out


def test_use_custom_url_without_the_output_fails_with_a_clear_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing(session: Any, stack: str, key: str) -> str:
        raise SystemExit(f"error: stack {stack} has no {key} output")

    monkeypatch.setattr(smoke, "stack_output", missing)
    cognito = FakeCognito()

    with pytest.raises(SystemExit, match="WebSocketCustomUrl"):
        smoke.main(custom_args(), session=FakeSession(cognito), connector=FakeServer().connect)
    assert cognito.calls == []


def test_use_custom_url_and_ws_url_are_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as stop:
        smoke.main(
            custom_args("--ws-url", WS_URL),
            session=FakeSession(FakeCognito()),
            connector=FakeServer().connect,
        )
    assert stop.value.code == 2


@pytest.mark.parametrize(
    "extra",
    [
        ["--env", "prod"],
        ["--stack", "stk-useast2-oecalc-ws-prod"],
        ["--profile", "tf-local-admin-prod"],
    ],
)
def test_use_custom_url_keeps_the_dev_only_refusal(extra: list[str]) -> None:
    cognito = FakeCognito()

    with pytest.raises(SystemExit, match="dev only"):
        smoke.main(
            custom_args(*extra), session=FakeSession(cognito), connector=FakeServer().connect
        )
    assert cognito.calls == []


BYPASS_URLS = [
    "https://wss.example.invalid",
    "wss://ws.example.invalid",
    "wss://abc.execute-api.us-east-2.amazonaws.com/dev",
    "wss://x.invalid/prod",
    "wss://wss.@evil.example/",
    "wss://wss.x.amazonaws.com./",
    "wss://wss.x.amazonaws.com/",
    "wss://WS.X.AMAZONAWS.COM/",
    "wss://wss.example.invalid:0/",
    "wss://wss.example.invalid:8443/",
    "wss://user:pass@wss.example.invalid/",
    "wss://evil.example@wss.example.invalid/",
    "wss://wss.example.invalid/?a=b",
    "wss://wss.example.invalid/#f",
    "wss://wss.example.invalid./",
    "wss://wss.example.invalid/dev",
    "wss://notws.example.invalid/",
    "",
]


@pytest.mark.parametrize("value", BYPASS_URLS)
def test_use_custom_url_refuses_an_output_that_is_not_the_ws_host(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setattr(smoke, "stack_output", lambda session, stack, key: value)
    cognito = FakeCognito()
    server = FakeServer()

    with pytest.raises(SystemExit, match="custom"):
        smoke.main(custom_args(), session=FakeSession(cognito), connector=server.connect)
    assert cognito.calls == []
    assert server.urls == []


@pytest.mark.parametrize("value", BYPASS_URLS)
def test_use_custom_url_validates_before_reading_the_secret(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setattr(smoke, "stack_output", lambda session, stack, key: value)
    session = FakeSession(FakeCognito())

    with pytest.raises(SystemExit):
        smoke.main(custom_args(), session=session, connector=FakeServer().connect)
    assert session.secret_reads == []


def test_the_dev_only_refusal_reads_no_secret_either() -> None:
    session = FakeSession(FakeCognito())

    with pytest.raises(SystemExit, match="dev only"):
        smoke.main(custom_args("--env", "prod"), session=session, connector=FakeServer().connect)
    assert session.secret_reads == []


def test_use_custom_url_connects_only_to_the_validated_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        smoke, "stack_output", lambda session, stack, key: "WSS://WSS.Example.INVALID/"
    )
    server = FakeServer()

    assert (
        smoke.main(custom_args(), session=FakeSession(FakeCognito()), connector=server.connect) == 0
    )
    assert all(url.startswith("wss://wss.example.invalid/?token=") for url in server.urls)


def test_token_url_adds_the_root_path_when_there_is_none() -> None:
    assert smoke.token_url(CUSTOM_URL, "t") == f"{CUSTOM_URL}/?token=t"


def test_the_real_connector_offers_the_marker_subprotocol_and_keeps_the_library_quiet(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class FakeConnection:
        def __enter__(self) -> FakeConnection:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def connect(url: str, **kwargs: Any) -> FakeConnection:
        calls.append({"url": url, **kwargs})
        return FakeConnection()

    modules = {name: types.ModuleType(name) for name in (
        "websockets", "websockets.exceptions", "websockets.sync", "websockets.sync.client", "websockets.typing"
    )}  # fmt: skip
    modules["websockets.exceptions"].InvalidStatus = type("InvalidStatus", (Exception,), {})  # type: ignore[attr-defined]
    modules["websockets.sync.client"].connect = connect  # type: ignore[attr-defined]
    modules["websockets.typing"].Subprotocol = str  # type: ignore[attr-defined]
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)

    with smoke.websockets_connector(f"{WS_URL}?token=canary.token-value"):
        pass

    assert calls[0]["subprotocols"] == ["oecalc.v1"]


def test_the_module_sets_the_websockets_logger_to_warning_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The library logs the handshake URL (the token) at DEBUG, so the level must be set explicitly by the module:
    # an inherited WARNING from the root logger would hide a removed protection.
    logger = logging.getLogger("websockets")
    monkeypatch.setattr(logger, "level", logging.NOTSET)

    runpy.run_path(smoke.__file__)

    assert logger.level == logging.WARNING


def test_an_outputs_file_of_another_stage_is_refused_before_the_secret(tmp_path: Path) -> None:
    path = tmp_path / "outputs.json"
    path.write_text('{"WebSocketUrl": "wss://socket.example.invalid/prod"}')
    cognito = FakeCognito()
    with pytest.raises(SystemExit, match="not of a dev stage"):
        smoke.main(
            args()[:-2] + ["--outputs-file", str(path)],
            session=FakeSession(cognito),
            connector=FakeServer().connect,
        )
    assert cognito.calls == []
