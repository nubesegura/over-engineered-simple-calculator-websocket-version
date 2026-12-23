"""Offline checks of the authenticated e2e driver with fakes (no AWS, no network, no real clock).

Run: python -m pytest scripts/e2e/tests/test_auth_e2e.py -q
"""

from __future__ import annotations

import json
import logging
import re
import runpy
import sys
import types
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import auth_e2e
import auth_e2e_aws
import auth_e2e_checks
import auth_e2e_config
import auth_e2e_net
import e2e_redact
from auth_e2e_aws import MissingOutputs, read_outputs, read_outputs_file
from auth_e2e_net import Refused
from custom_url import split_custom_ws_url

ID_TOKEN = "id-token-value-0001"
ACCESS_TOKEN = "access-token-value-0002"
JWT_ID_TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJpZC0wMDAxIn0.c2lnbmF0dXJlLWlk"
JWT_ACCESS_TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhY2MtMDAyIn0.c2lnbmF0dXJlLWFj"
STACK = {
    "UserPoolId": "pool-example",
    "UserPoolClientId": "client-example",
    "GraphQlUrl": "https://graphql.example.invalid/graphql",
    "WebSocketUrl": "wss://wss.example.invalid/dev",
    "EventsHttpDomain": "events.example.invalid",
    "EventsRealtimeDomain": "events-rt.example.invalid",
}
ACCESS_LINES = [
    json.dumps({"eventType": kind, "subPrefix": "abcd1234", "status": "200"})
    for kind in ("CONNECT", "MESSAGE", "DISCONNECT")
]


class AwsError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(f"{code} with a detail that must never be printed")
        self.response = {"Error": {"Code": code}}


class FakeCognito:
    def __init__(
        self,
        group: bool = False,
        fail_create: bool = False,
        fail_delete: bool = False,
        id_token: str = ID_TOKEN,
        access_token: str = ACCESS_TOKEN,
    ) -> None:
        self.id_token = id_token
        self.access_token = access_token
        self.usernames: list[str] = []
        self.group = group
        self.fail_create = fail_create
        self.fail_delete = fail_delete
        self.calls: list[str] = []
        self.passwords: list[str] = []
        self.joined = False

    def admin_create_user(self, **kwargs: Any) -> None:
        self.calls.append("create")
        self.usernames.append(kwargs["Username"])
        self.passwords.append(kwargs["TemporaryPassword"])

    def admin_set_user_password(self, **kwargs: Any) -> None:
        self.calls.append("set-password")
        assert kwargs["Permanent"] is True
        self.passwords.append(kwargs["Password"])
        if self.fail_create:
            raise AwsError("InvalidPasswordException")

    def admin_delete_user(self, **_: Any) -> None:
        self.calls.append("delete")
        if self.fail_delete:
            raise AwsError("AccessDeniedException")

    def initiate_auth(self, **_: Any) -> dict[str, Any]:
        issued = "group-token" if self.joined else self.id_token
        return {"AuthenticationResult": {"IdToken": issued, "AccessToken": self.access_token}}

    def get_group(self, **_: Any) -> dict[str, Any]:
        if not self.group:
            raise AwsError("ResourceNotFoundException")
        return {}

    def admin_add_user_to_group(self, **_: Any) -> None:
        self.joined = True


class FakeCloudFormation:
    def __init__(self, outputs: Mapping[str, str]) -> None:
        self.outputs = outputs

    def describe_stacks(self, **_: Any) -> dict[str, Any]:
        items = [{"OutputKey": key, "OutputValue": value} for key, value in self.outputs.items()]
        return {"Stacks": [{"Outputs": items}]}


class FakeLogs:
    def __init__(
        self,
        groups: dict[str, list[str]],
        errors: list[str] | None = None,
        leak: Callable[[], str] | None = None,
    ) -> None:
        self.groups = groups
        self.leak = leak
        self.errors = errors or []
        self.pages = 0

    def filter_log_events(self, **kwargs: Any) -> dict[str, Any]:
        self.pages += 1
        if kwargs.get("filterPattern"):
            messages = self.errors
        else:
            name = kwargs["logGroupName"]
            messages = self.groups["publisher" if "ops-publisher" in name else "access"]
            if self.leak is not None and "ops-publisher" not in name:
                messages = [*messages, f"extra line {self.leak()}"]
        return {"events": [{"message": item} for item in messages]}


class FakeCloudWatch:
    def __init__(self, fail_describe: bool = False) -> None:
        self.state = "OK"
        self.states: list[str] = []
        self.fail_describe = fail_describe

    def set_alarm_state(self, **kwargs: Any) -> None:
        self.state = kwargs["StateValue"]
        self.states.append(self.state)

    def describe_alarms(self, **_: Any) -> dict[str, Any]:
        if self.fail_describe:
            raise AwsError("ThrottlingException")
        return {"MetricAlarms": [{"StateValue": self.state}]}


class FakeSession:
    def __init__(self, clients: dict[str, Any]) -> None:
        self._clients = clients

    def client(self, service: str) -> Any:
        return self._clients[service]


class Backend:
    """Fake GraphQL and WebSocket services; the flags switch on a wrong behavior."""

    def __init__(
        self,
        accept_access_token: bool = False,
        accept_ops: bool = False,
        publish: bool = True,
        graphql_raises: bool = False,
        access_token: str = ACCESS_TOKEN,
        refusal: tuple[int, dict[str, Any]] | None = None,
        events_error: dict[str, Any] | None = None,
    ) -> None:
        self.access_token = access_token
        self.refusal = refusal or (401, {"errors": [{"errorType": "UnauthorizedException"}]})
        self.events_error = events_error
        self.accept_access_token = accept_access_token
        self.accept_ops = accept_ops
        self.publish = publish
        self.graphql_raises = graphql_raises
        self.rows: list[str] = []
        self.published: list[str] = []
        self.ws_offers: list[tuple[str, ...]] = []

    def post(
        self, url: str, headers: Mapping[str, str], payload: dict[str, Any]
    ) -> tuple[int, dict[str, Any]]:
        if self.graphql_raises:
            raise AwsError("ConnectionError")
        token = headers["Authorization"]
        if token == self.access_token and not self.accept_access_token:
            return self.refusal
        variables = payload["variables"]
        if "input" in variables:
            tx_id = variables["input"]["txId"]
            if tx_id not in self.rows:
                self.rows.append(tx_id)
            calculation = {"txId": tx_id, "result": 42, "status": "OK"}
            return 200, {"data": {"calculate": calculation}}
        return 200, {"data": {"history": {"items": [{"txId": item} for item in self.rows]}}}

    @contextmanager
    def connect(
        self, url: str, headers: Mapping[str, str], protocols: Sequence[str]
    ) -> Iterator[Any]:
        if auth_e2e_checks.EVENTS_SUBPROTOCOL in protocols:
            yield from self._events(protocols)
            return
        self.ws_offers.append(tuple(protocols))
        if protocols != ("oecalc.v1",):
            raise Refused(401)  # like prod: the identity source needs the marker
        if headers["Authorization"] == self.access_token and not self.accept_access_token:
            raise Refused(403)
        yield WsSocket(self)

    def _events(self, protocols: Sequence[str]) -> Iterator[Any]:
        yield EventsSocket(self)


class WsSocket:
    def __init__(self, backend: Backend) -> None:
        self.backend = backend
        self.sent: dict[str, Any] = {}

    def send(self, message: str) -> None:
        self.sent = json.loads(message)

    def recv(self, timeout: float) -> str:
        tx_id = self.sent["txId"]
        if self.backend.publish:
            self.backend.published.append(tx_id)
        result = {"txId": tx_id, "result": 42}
        return json.dumps({"type": "result", "calculation": result})


class EventsSocket:
    def __init__(self, backend: Backend) -> None:
        self.backend = backend
        self.queue: list[dict[str, Any]] = []
        self.sub_id = ""

    def send(self, message: str) -> None:
        decoded = json.loads(message)
        if decoded["type"] == "connection_init":
            self.queue.append({"type": "ka"})
            self.queue.append({"type": "connection_ack"})
        elif decoded["type"] == "subscribe":
            self.sub_id = decoded["id"]
            allowed = (
                self.backend.accept_ops
                or decoded["authorization"]["Authorization"] == "group-token"
            )
            if allowed:
                self.queue.append({"type": "subscribe_success", "id": self.sub_id})
            elif self.backend.events_error is not None:
                self.queue.append(self.backend.events_error | {"id": self.sub_id})
            else:
                errors = [{"errorType": "UnauthorizedException"}]
                self.queue.append({"type": "subscribe_error", "id": self.sub_id, "errors": errors})

    def recv(self, timeout: float) -> str:
        if self.queue:
            return json.dumps(self.queue.pop(0))
        for tx_id in self.backend.published:
            self.backend.published.remove(tx_id)
            event = json.dumps({"type": "operation", "txId": tx_id})
            return json.dumps({"type": "data", "id": self.sub_id, "event": event})
        raise TimeoutError


class Harness:
    def __init__(self, **options: Any) -> None:
        group = bool(options.pop("group", False))
        cognito_options = {
            key: options.pop(key) for key in ("fail_create", "fail_delete") if key in options
        }
        log_errors = options.pop("log_errors", None)
        access = options.pop("access", ACCESS_LINES)
        publisher = options.pop("publisher", ["one line"])
        id_token = options.pop("id_token", ID_TOKEN)
        access_token = options.pop("access_token", ACCESS_TOKEN)
        leak = options.pop("leak", None)
        self.cognito = FakeCognito(
            group=group, id_token=id_token, access_token=access_token, **cognito_options
        )
        self.cloudwatch = FakeCloudWatch(fail_describe=bool(options.pop("fail_alarm", False)))
        self.backend = Backend(access_token=access_token, **options)
        leaks = {
            "id token": lambda: id_token,
            "access token": lambda: access_token,
            "password": lambda: self.cognito.passwords[-1],
            "user name": lambda: self.cognito.usernames[0],
        }
        self.logs = FakeLogs(
            {"publisher": publisher, "access": access}, log_errors, leaks.get(leak or "")
        )
        self.output: list[str] = []
        self.sleeps: list[float] = []

    def session(self, stack: Mapping[str, str] = STACK) -> FakeSession:
        return FakeSession(
            {
                "cloudformation": FakeCloudFormation(stack),
                "cognito-idp": self.cognito,
                "logs": self.logs,
                "cloudwatch": self.cloudwatch,
            }
        )

    def run(self, *argv: str, stack: Mapping[str, str] = STACK) -> int:
        return auth_e2e.main(
            list(argv),
            session=self.session(stack),
            connector=self.backend.connect,
            post=self.backend.post,
            sleep=self.sleeps.append,
            clock=lambda: 1_800_000_000.0,
            env_file=None,
            write=self.output.append,
        )

    @property
    def text(self) -> str:
        return "\n".join(self.output)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("E2E_ENV", "E2E_AWS_PROFILE", "E2E_STACK_NAME", "E2E_OPS_GROUP", "E2E_ALARM_NAME"):
        monkeypatch.delenv(name, raising=False)


def lines(harness: Harness, prefix: str) -> list[str]:
    return [line for line in harness.output if prefix in line]


def test_full_run_without_ops_group_passes_and_cleans_up() -> None:
    harness = Harness()
    assert harness.run() == 0, harness.text
    assert not any(line.startswith("FAIL") for line in harness.output)
    assert "N8 ops subscription refused" in harness.text
    assert lines(harness, "SKIP ops operator receives")
    assert harness.cognito.calls == ["create", "set-password", "delete"]
    assert harness.cloudwatch.states == ["ALARM", "OK"]


def test_every_websocket_connect_offers_the_marker_subprotocol() -> None:
    harness = Harness()
    assert harness.run() == 0, harness.text
    assert harness.backend.ws_offers
    assert set(harness.backend.ws_offers) == {("oecalc.v1",)}


def install_fake_websockets(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace the `websockets` modules the real connector imports; the CI job does not install the package."""
    calls: list[dict[str, Any]] = []

    class FakeConnection:
        def __enter__(self) -> FakeConnection:
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def connect(url: str, **kwargs: Any) -> FakeConnection:
        calls.append({"url": url, **kwargs})
        return FakeConnection()

    modules = {
        "websockets": types.ModuleType("websockets"),
        "websockets.exceptions": types.ModuleType("websockets.exceptions"),
        "websockets.sync": types.ModuleType("websockets.sync"),
        "websockets.sync.client": types.ModuleType("websockets.sync.client"),
        "websockets.typing": types.ModuleType("websockets.typing"),
    }
    modules["websockets.exceptions"].InvalidStatus = type("InvalidStatus", (Exception,), {})  # type: ignore[attr-defined]
    modules["websockets.sync.client"].connect = connect  # type: ignore[attr-defined]
    modules["websockets.typing"].Subprotocol = str  # type: ignore[attr-defined]
    for name, module in modules.items():
        monkeypatch.setitem(sys.modules, name, module)
    return calls


def test_the_real_connector_passes_the_offered_subprotocols_to_the_library(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = install_fake_websockets(monkeypatch)

    with auth_e2e_net.websockets_connector(
        "wss://example.invalid/dev", {"Authorization": ID_TOKEN}, ("oecalc.v1",)
    ):
        pass

    assert calls[0]["subprotocols"] == ["oecalc.v1"]
    assert calls[0]["additional_headers"] == {"Authorization": ID_TOKEN}


def test_the_module_sets_the_websockets_logger_to_warning_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The library logs the handshake headers (the token) at DEBUG, so the level must be set explicitly by the
    # module: an inherited WARNING from the root logger would hide a removed protection.
    logger = logging.getLogger("websockets")
    monkeypatch.setattr(logger, "level", logging.NOTSET)

    runpy.run_path(auth_e2e_net.__file__)

    assert logger.level == logging.WARNING


def test_a_run_with_debug_requested_logs_no_token(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    harness = Harness()

    assert harness.run() == 0, harness.text

    for secret in (ID_TOKEN, ACCESS_TOKEN, JWT_ID_TOKEN):
        assert secret not in caplog.text
        assert secret not in harness.text


def test_output_holds_no_token_password_user_or_identifier() -> None:
    harness = Harness()
    harness.run()
    for secret in (ID_TOKEN, ACCESS_TOKEN, *harness.cognito.passwords, *STACK.values()):
        assert secret not in harness.text
    assert "e2e-" not in harness.text
    assert not re.search(r"\d{12}", harness.text)


@pytest.mark.parametrize("leak", ["id token", "access token", "password", "user name"])
@pytest.mark.parametrize("tokens", ["opaque", "jwt"])
def test_a_secret_in_a_log_line_is_detected_and_never_printed(leak: str, tokens: str) -> None:
    """Deleting any `masker.add` call must fail this test: the log check can only see what the masker knows."""
    kinds = {"opaque": (ID_TOKEN, ACCESS_TOKEN), "jwt": (JWT_ID_TOKEN, JWT_ACCESS_TOKEN)}
    id_token, access_token = kinds[tokens]
    harness = Harness(leak=leak, id_token=id_token, access_token=access_token)
    assert harness.run() == 1
    assert lines(harness, "FAIL WebSocket access log lines")
    assert "holds a token or identifier" in harness.text
    secrets = [id_token, access_token, *harness.cognito.passwords, *harness.cognito.usernames]
    for secret in secrets:
        assert secret not in harness.text
    assert "e2e-" not in harness.text


def test_signing_in_registers_the_user_name_password_and_both_tokens() -> None:
    masker = e2e_redact.Masker()
    user = auth_e2e_aws.TemporaryUser(FakeCognito(), "pool", masker)
    tokens = user.sign_in("client", masker)
    shown = masker.mask(f"{user.username} {user.password} {tokens.id_token} {tokens.access_token}")
    assert shown == "*** *** *** ***"


def test_operator_receives_the_event_when_the_group_exists() -> None:
    harness = Harness(group=True)
    assert harness.run() == 0, harness.text
    assert harness.cognito.joined
    assert lines(harness, "PASS ops operator receives")
    assert lines(harness, "PASS N8")


def test_operator_does_not_receive_the_event_when_nothing_is_published() -> None:
    harness = Harness(group=True, publish=False)
    assert harness.run() == 1
    assert lines(harness, "FAIL ops operator receives")


def test_ops_subscription_accepted_for_a_non_operator_fails() -> None:
    harness = Harness(accept_ops=True)
    assert harness.run() == 1
    assert lines(harness, "FAIL N8")


def test_a_validation_error_is_not_a_refusal_of_the_access_token() -> None:
    refusal = (200, {"errors": [{"errorType": "ValidationError", "message": "bad query"}]})
    harness = Harness(refusal=refusal)
    assert harness.run() == 1
    assert len(lines(harness, "FAIL N5 access token refused by GraphQL")) == 2


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (401, {}, True),
        (403, {"errors": []}, True),
        (200, {"errors": [{"errorType": "UnauthorizedException"}]}, True),
        (200, {"errors": [{"errorType": "Unauthorized"}]}, True),
        (200, {"errors": [{"errorType": "UNAUTHORIZED"}], "data": None}, True),
        (200, {"errors": [{"errorType": "ValidationError"}]}, False),
        (200, {"errors": [{"message": "no type"}]}, False),
        (200, {"errors": "UnauthorizedException"}, False),
        (200, {"errors": []}, False),
        (500, {"errors": [{"errorType": "InternalFailure"}]}, False),
        (200, {"data": {"history": {"items": []}}}, False),
        (
            200,
            {
                "data": {"calculate": {"txId": "t", "result": 1, "status": "OK"}},
                "errors": [{"errorType": "UnauthorizedException"}],
            },
            False,
        ),
    ],
)
def test_graphql_refusal_needs_http_401_or_403_or_an_unauthorized_error(
    status: int, body: dict[str, Any], expected: bool
) -> None:
    assert auth_e2e_checks.graphql_refused(status, body) is expected


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        ({"type": "connection_error"}, "connection_error"),
        (
            {"type": "subscribe_error", "errors": [{"errorType": "ValidationException"}]},
            "ValidationException",
        ),
        ({"type": "subscribe_error", "errors": [{"errorType": "Bad Type!"}]}, "subscribe_error"),
        ({"type": "subscribe_error", "errors": [{"errorType": "A" * 65}]}, "subscribe_error"),
        ({"type": "subscribe_error", "errors": []}, "subscribe_error"),
    ],
    ids=["bare-connection-error", "validation", "not-alphabetic", "too-long", "no-errors"],
)
def test_ops_refusal_for_another_reason_is_not_n8(error: dict[str, Any], kind: str) -> None:
    harness = Harness(events_error=error)
    assert harness.run() == 1
    assert lines(
        harness,
        f"FAIL N8 ops subscription refused for a user outside the operators group: refused, but not as unauthorized ({kind})",
    )
    assert not lines(harness, "PASS N8")


def test_ops_refusal_by_a_connection_error_with_the_unauthorized_type_passes() -> None:
    error = {"type": "connection_error", "errors": [{"errorType": "UnauthorizedException"}]}
    harness = Harness(events_error=error)
    assert harness.run() == 0, harness.text
    assert lines(harness, "PASS N8")


def test_access_token_accepted_by_the_apis_fails() -> None:
    harness = Harness(accept_access_token=True)
    assert harness.run() == 1
    assert len(lines(harness, "FAIL N5")) == 3


def test_user_is_deleted_when_a_step_stops_with_an_error() -> None:
    harness = Harness(graphql_raises=True)
    assert harness.run() == 1
    assert "delete" in harness.cognito.calls
    assert lines(harness, "FAIL GraphQL: stopped by AwsError")
    assert "detail that must never be printed" not in harness.text


def test_user_is_deleted_when_creation_fails_halfway() -> None:
    harness = Harness(fail_create=True)
    assert harness.run() == 1
    assert harness.cognito.calls[-1] == "delete"
    assert lines(harness, "FAIL temporary user and sign-in")
    assert not lines(harness, "PASS GraphQL")


def test_a_failed_cleanup_is_reported_and_fails_the_run() -> None:
    harness = Harness(fail_delete=True)
    assert harness.run() == 1
    assert lines(
        harness, "FAIL temporary user deleted: cleanup failed: AwsError (AccessDeniedException)"
    )


def test_missing_access_log_delivery_is_recorded_not_failed() -> None:
    harness = Harness(access=[])
    assert harness.run() == 0
    assert lines(harness, "RECORD WebSocket access log")
    assert len(harness.sleeps) == auth_e2e_checks.LOG_ATTEMPTS - 1


def test_partial_access_log_delivery_fails_naming_the_missing_types() -> None:
    harness = Harness(access=ACCESS_LINES[:2])
    assert harness.run() == 1
    assert lines(harness, "missing event types: DISCONNECT")


def test_access_log_line_with_a_long_sub_prefix_fails() -> None:
    long_line = json.dumps({"eventType": "CONNECT", "subPrefix": "0123456789"})
    harness = Harness(access=[long_line, *ACCESS_LINES])
    assert harness.run() == 1
    assert lines(harness, "more than the 8-character sub prefix")


def test_publisher_errors_and_silence_fail() -> None:
    assert Harness(log_errors=["boom"]).run() == 1
    harness = Harness(publisher=[])
    assert harness.run() == 1
    assert lines(harness, "FAIL ops-publisher logs show activity and no errors: no log line")


def test_alarm_returns_to_ok_even_when_the_state_read_fails() -> None:
    harness = Harness(fail_alarm=True)
    assert harness.run() == 1
    assert harness.cloudwatch.states == ["ALARM", "OK"]


def test_skip_alarm_leaves_the_alarm_alone() -> None:
    harness = Harness()
    assert harness.run("--skip-alarm") == 0
    assert harness.cloudwatch.states == []


def test_prod_is_refused_before_any_call() -> None:
    harness = Harness()
    assert harness.run("--env", "prod") == 2
    assert harness.cognito.calls == []


def test_missing_stack_outputs_are_named_and_stop_the_run() -> None:
    harness = Harness()
    partial = {key: value for key, value in STACK.items() if key != "GraphQlUrl"}
    assert harness.run(stack=partial) == 1
    assert "GraphQlUrl" in harness.text
    assert harness.cognito.calls == []


def test_masker_hides_registered_values_jwts_and_account_ids() -> None:
    masker = e2e_redact.Masker()
    masker.add("super-secret-value")
    masker.add("short")
    text = "a super-secret-value b short eyJhbGciOiJub25l.payload.sig 123456789012 42"
    assert masker.mask(text) == "a *** b short *** *** 42"


def test_report_guard_reports_type_and_code_only() -> None:
    report = e2e_redact.Report(e2e_redact.Masker(), lambda _: None)

    def step() -> None:
        raise AwsError("ThrottlingException")

    report.guard("step", step)
    assert report.results == [("FAIL", "step", "stopped by AwsError (ThrottlingException)")]
    assert report.failed


def test_generated_password_meets_a_four_class_policy_and_differs() -> None:
    first, second = auth_e2e_aws.generate_password(), auth_e2e_aws.generate_password()
    assert first != second
    assert len(first) >= 24
    assert re.search(r"[a-z]", first) and re.search(r"[A-Z]", first)
    assert re.search(r"\d", first) and re.search(r"[^A-Za-z0-9]", first)


def test_poll_is_bounded_and_returns_the_first_result() -> None:
    slept: list[float] = []
    assert auth_e2e_aws.poll(3, 1.0, slept.append, lambda: None) is None
    assert slept == [1.0, 1.0]
    assert auth_e2e_aws.poll(3, 1.0, slept.append, lambda: "found") == "found"


def test_env_file_sets_only_unset_e2e_variables(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_text(
        "# comment\nE2E_OPS_GROUP='operators'\nE2E_ENV=dev\nOTHER=1\n", encoding="utf-8"
    )
    environment = {"E2E_ENV": "prod"}
    auth_e2e_config.load_env_file(path, environment)
    assert environment == {"E2E_ENV": "prod", "E2E_OPS_GROUP": "operators"}
    auth_e2e_config.load_env_file(tmp_path / "missing", environment)


def test_custom_url_parser_accepts_only_a_plain_custom_host() -> None:
    assert split_custom_ws_url("wss://wss.example.org", allow_path=False) == (
        "wss.example.org",
        "/",
    )
    for bad in (
        "wss://wss.example.org:443",
        "wss://u@wss.example.org",
        "wss://wss.example.org/?x=1",
        "wss://api.example.org",
        "wss://ws.example.org",
        "wss://wss.abc.execute-api.us-east-2.amazonaws.com",
        "ws://wss.example.org",
    ):
        with pytest.raises(ValueError):
            split_custom_ws_url(bad)
    with pytest.raises(ValueError):
        split_custom_ws_url("wss://wss.example.org/dev", allow_path=False)


def test_the_outputs_file_gives_the_same_values_as_the_stack(tmp_path: Path) -> None:
    path = tmp_path / "outputs.json"
    path.write_text(json.dumps(STACK))
    cloudformation = FakeCloudFormation(STACK)
    assert read_outputs_file(path) == read_outputs(cloudformation, "stk")
    path.write_text(json.dumps({key: value for key, value in STACK.items() if key != "GraphQlUrl"}))
    with pytest.raises(MissingOutputs, match="GraphQlUrl"):
        read_outputs_file(path)
