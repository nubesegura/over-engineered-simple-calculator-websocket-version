import json
import stat
from pathlib import Path

from tests.conftest import EMAIL, SUB, Env


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_configure_reads_stack_outputs(env: Env) -> None:
    result = env.invoke(
        "configure", "--stack", "stk-useast2-oecalc-ws-dev", "--region", "us-east-2"
    )

    assert result.exit_code == 0
    saved = json.loads(env.home.config_path.read_text())
    assert saved["user_pool_id"] == "pool-id"
    assert saved["graphql_url"] == "https://example.invalid/graphql"


def test_configure_accepts_explicit_values(env: Env) -> None:
    result = env.invoke(
        "configure",
        *("--region", "us-east-2", "--user-pool-id", "p", "--client-id", "c"),
        *("--graphql-url", "https://example.invalid/g"),
    )

    assert result.exit_code == 0
    assert json.loads(env.home.config_path.read_text())["client_id"] == "c"


def test_configure_fails_when_stack_lacks_outputs(env: Env) -> None:
    del env.stack_outputs["GraphQlUrl"]

    result = env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-dev")

    assert result.exit_code == 1
    assert "GraphQlUrl" in result.output


def test_configure_without_source_fails(env: Env) -> None:
    assert env.invoke("configure").exit_code == 1


def test_login_stores_tokens_with_mode_600(env: Env) -> None:
    env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-dev")

    result = env.invoke("login")

    assert result.exit_code == 0
    assert mode(env.home.tokens_path) == 0o600
    assert mode(env.home.config_path) == 0o600
    assert env.cognito.calls[0]["AuthFlow"] == "USER_PASSWORD_AUTH"
    assert "Sup3r-Secret-Pass!" not in result.output


def test_login_failure_message_is_generic(env: Env) -> None:
    env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-dev")
    env.cognito.fail = True

    result = env.invoke("login")

    assert result.exit_code == 1
    assert "check your email and password" in result.output
    assert "NotAuthorized" not in result.output
    assert not env.home.tokens_path.exists()


def test_login_requires_configuration(env: Env) -> None:
    result = env.invoke("login")

    assert result.exit_code == 1
    assert "calc configure" in result.output


def test_whoami_prints_email_and_sub_without_network(env: Env) -> None:
    env.configure_and_login()
    env.cognito.fail = True

    result = env.invoke("whoami")

    assert result.exit_code == 0
    assert EMAIL in result.output
    assert SUB in result.output


def test_whoami_requires_login(env: Env) -> None:
    assert env.invoke("whoami").exit_code == 1


def test_logout_deletes_tokens(env: Env) -> None:
    env.configure_and_login()

    assert env.invoke("logout").exit_code == 0
    assert not env.home.tokens_path.exists()
    assert env.invoke("logout").exit_code == 0


def test_configure_for_another_user_pool_discards_tokens(env: Env) -> None:
    env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-dev")
    env.invoke("login")
    assert env.home.tokens_path.exists()

    env.stack_outputs["UserPoolId"] = "other-pool-id"
    env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-prod")

    assert not env.home.tokens_path.exists()


def test_configure_again_for_the_same_user_pool_keeps_tokens(env: Env) -> None:
    env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-dev")
    env.invoke("login")

    env.invoke("configure", "--stack", "stk-useast2-oecalc-ws-dev")

    assert env.home.tokens_path.exists()
