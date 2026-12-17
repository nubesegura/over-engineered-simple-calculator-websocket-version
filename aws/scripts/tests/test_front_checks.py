"""Front checks: each check passes and fails, only variable names and status words are printed, ids are masked first."""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from botocore.exceptions import ClientError

import front_checks
from front_checks import Clients, FrontCheckError
from iac_common import ScriptError
from mask import Masker

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/example-deploy"
BUCKET = "example-artifacts-bucket"
CERT_ARN = f"arn:aws:acm:us-east-2:{ACCOUNT}:certificate/00000000-0000-0000-0000-000000000000"
HOST = "wss.example.invalid"
CW_ROLE = f"arn:aws:iam::{ACCOUNT}:role/example-apigw-logs"
POOL = "us-east-2_ExamplePool"
WEB = "examplewebclient000001"
PUBLIC = "examplecliclient000002"
EMAIL = "ops@example.invalid"
SECRET_VALUES = (ACCOUNT, ROLE_ARN, BUCKET, CERT_ARN, HOST, CW_ROLE, POOL, WEB, PUBLIC, EMAIL)

BASE_ENV = {
    "IAC_TOOL": "cloudformation",
    "ROLE_ARN": ROLE_ARN,
    "AWS_ACCOUNT_ID": ACCOUNT,
    "SUPPORT_EMAIL": EMAIL,
    "COGNITO_USER_POOL_ID": POOL,
    "COGNITO_APP_CLIENT_ID": WEB,
    "COGNITO_PUBLIC_APP_CLIENT_ID": PUBLIC,
}


@dataclass
class Fakes:
    """In-memory AWS clients; ``spy`` records what had been printed when the first call happened."""

    out: io.StringIO
    account: str = ACCOUNT
    parameters: dict[str, str] = field(
        default_factory=lambda: {
            "/addons/org/sam-artifacts/bucket-name": BUCKET,
            "/oecalc/dev/ws-certificate-arn": CERT_ARN,
        }
    )
    certificate: dict[str, Any] = field(default_factory=lambda: {"Status": "ISSUED", "DomainName": HOST})
    cloudwatch_role: str | None = CW_ROLE
    printed_at_first_call: str | None = None
    calls: list[str] = field(default_factory=list)

    def _record(self, name: str) -> None:
        if self.printed_at_first_call is None:
            self.printed_at_first_call = self.out.getvalue()
        self.calls.append(name)

    def get_caller_identity(self) -> dict[str, str]:
        self._record("sts")
        return {"Account": self.account}

    def get_parameter(self, Name: str) -> dict[str, Any]:
        self._record("ssm")
        if Name not in self.parameters:
            raise ClientError({"Error": {"Code": "ParameterNotFound", "Message": f"{Name} {ACCOUNT}"}}, "GetParameter")
        return {"Parameter": {"Value": self.parameters[Name]}}

    def describe_certificate(self, CertificateArn: str) -> dict[str, Any]:
        self._record("acm")
        assert CertificateArn == CERT_ARN
        return {"Certificate": self.certificate}

    def get_account(self) -> dict[str, Any]:
        self._record("apigateway")
        return {"cloudwatchRoleArn": self.cloudwatch_role} if self.cloudwatch_role else {}

    def clients(self) -> Clients:
        return Clients(sts=self, ssm=self, acm=self, apigateway=self)


@pytest.fixture
def out() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def fakes(out: io.StringIO) -> Fakes:
    return Fakes(out=out)


def run(
    fakes: Fakes, out: io.StringIO, *, env: str = "dev", deploy: bool = True, environ: dict[str, str] | None = None
) -> front_checks.RuntimeValues:
    masker = Masker(out=out, environ={})
    return front_checks.run_front_checks(
        env, deploy=deploy, environ=BASE_ENV if environ is None else environ, clients=fakes.clients(), masker=masker
    )


def without(*names: str) -> dict[str, str]:
    return {key: value for key, value in BASE_ENV.items() if key not in names}


def test_dev_deploy_resolves_every_runtime_value(fakes: Fakes, out: io.StringIO) -> None:
    values = run(fakes, out)
    assert values.artifacts_bucket == BUCKET
    assert values.ws_certificate_arn == CERT_ARN
    assert values.ws_domain_name == HOST
    assert values.api_gateway_cloudwatch_role_arn == CW_ROLE
    assert values.cognito_user_pool_id == POOL
    assert values.support_email == EMAIL


def test_every_value_is_masked_before_the_first_aws_call(fakes: Fakes, out: io.StringIO) -> None:
    run(fakes, out)
    before = fakes.printed_at_first_call or ""
    for value in (ROLE_ARN, ACCOUNT, EMAIL, POOL, WEB, PUBLIC):
        assert f"::add-mask::{value}" in before
    for value in (BUCKET, CERT_ARN, HOST, CW_ROLE):
        assert f"::add-mask::{value}" in out.getvalue()


def test_values_are_masked_before_any_use(fakes: Fakes, out: io.StringIO) -> None:
    run(fakes, out)
    lines = out.getvalue().splitlines()
    assert all(line.startswith("::add-mask::") for line in lines)


def test_repr_never_shows_values(fakes: Fakes, out: io.StringIO) -> None:
    text = repr(run(fakes, out))
    assert not any(value in text for value in SECRET_VALUES)


def test_destroy_runs_only_the_account_check(fakes: Fakes, out: io.StringIO) -> None:
    values = run(
        fakes,
        out,
        deploy=False,
        environ={"IAC_TOOL": "cloudformation", "ROLE_ARN": ROLE_ARN, "AWS_ACCOUNT_ID": ACCOUNT},
    )
    assert fakes.calls == ["sts"]
    assert values.artifacts_bucket == ""


def test_prod_has_no_custom_domain(fakes: Fakes, out: io.StringIO) -> None:
    values = run(fakes, out, env="prod")
    assert values.ws_certificate_arn == ""
    assert values.ws_domain_name == ""
    assert "acm" not in fakes.calls


@pytest.mark.parametrize("tool", ["terraform", "CloudFormation"])
def test_iac_tool_other_than_cloudformation_is_refused_before_any_call(
    fakes: Fakes, out: io.StringIO, tool: str
) -> None:
    environ = {**BASE_ENV, "IAC_TOOL": tool}
    with pytest.raises(FrontCheckError) as error:
        run(fakes, out, environ=environ)
    assert tool not in str(error.value)
    assert fakes.calls == []


def test_unset_iac_tool_means_cloudformation(fakes: Fakes, out: io.StringIO) -> None:
    assert run(fakes, out, environ=without("IAC_TOOL")).artifacts_bucket == BUCKET


@pytest.mark.parametrize(
    "name",
    [
        "ROLE_ARN",
        "AWS_ACCOUNT_ID",
        "SUPPORT_EMAIL",
        "COGNITO_USER_POOL_ID",
        "COGNITO_APP_CLIENT_ID",
        "COGNITO_PUBLIC_APP_CLIENT_ID",
    ],
)
@pytest.mark.parametrize("blank", ["missing", "empty", "spaces"])
def test_missing_variable_is_named_without_values(fakes: Fakes, out: io.StringIO, name: str, blank: str) -> None:
    environ = without(name) if blank == "missing" else {**BASE_ENV, name: "" if blank == "empty" else "   "}
    with pytest.raises(FrontCheckError) as error:
        run(fakes, out, environ=environ)
    assert name in str(error.value)
    assert not any(value in str(error.value) for value in SECRET_VALUES)
    assert fakes.calls == []


def test_all_missing_names_are_listed_together(fakes: Fakes, out: io.StringIO) -> None:
    with pytest.raises(
        FrontCheckError, match=r"COGNITO_APP_CLIENT_ID.*SUPPORT_EMAIL|SUPPORT_EMAIL.*COGNITO_APP_CLIENT_ID"
    ):
        run(fakes, out, environ=without("SUPPORT_EMAIL", "COGNITO_APP_CLIENT_ID"))


def test_destroy_does_not_need_the_deploy_variables(fakes: Fakes, out: io.StringIO) -> None:
    run(fakes, out, deploy=False, environ={"ROLE_ARN": ROLE_ARN, "AWS_ACCOUNT_ID": ACCOUNT})


def test_identical_client_ids_are_refused(fakes: Fakes, out: io.StringIO) -> None:
    with pytest.raises(FrontCheckError, match="COGNITO_PUBLIC_APP_CLIENT_ID") as error:
        run(fakes, out, environ={**BASE_ENV, "COGNITO_PUBLIC_APP_CLIENT_ID": WEB})
    assert WEB not in str(error.value)
    assert fakes.calls == []


def test_account_mismatch_is_refused_without_ids(fakes: Fakes, out: io.StringIO) -> None:
    fakes.account = "999988887777"
    with pytest.raises(FrontCheckError) as error:
        run(fakes, out)
    assert ACCOUNT not in str(error.value)
    assert "999988887777" not in str(error.value)
    assert "999988887777" not in out.getvalue().replace("::add-mask::999988887777", "")


def test_actual_account_is_masked(fakes: Fakes, out: io.StringIO) -> None:
    fakes.account = "999988887777"
    with pytest.raises(FrontCheckError):
        run(fakes, out)
    assert "::add-mask::999988887777" in out.getvalue()


def test_missing_bucket_parameter_fails(fakes: Fakes, out: io.StringIO) -> None:
    del fakes.parameters["/addons/org/sam-artifacts/bucket-name"]
    with pytest.raises(FrontCheckError, match="artifacts bucket") as error:
        run(fakes, out)
    assert ACCOUNT not in str(error.value)


def test_empty_bucket_value_fails(fakes: Fakes, out: io.StringIO) -> None:
    fakes.parameters["/addons/org/sam-artifacts/bucket-name"] = ""
    with pytest.raises(FrontCheckError, match="artifacts bucket"):
        run(fakes, out)


def test_missing_certificate_parameter_fails(fakes: Fakes, out: io.StringIO) -> None:
    del fakes.parameters["/oecalc/dev/ws-certificate-arn"]
    with pytest.raises(FrontCheckError, match="certificate parameter"):
        run(fakes, out)


@pytest.mark.parametrize("status", ["PENDING_VALIDATION", "EXPIRED", "FAILED", ""])
def test_certificate_must_be_issued(fakes: Fakes, out: io.StringIO, status: str) -> None:
    fakes.certificate = {"Status": status, "DomainName": HOST}
    with pytest.raises(FrontCheckError, match="ISSUED"):
        run(fakes, out)


@pytest.mark.parametrize(
    "host",
    [
        "*.example.invalid",
        "www.example.invalid",
        "ws.example.invalid",
        "wss.*.example.invalid",
        "ws.",
        "wss.",
        "",
    ],
)
def test_certificate_host_must_start_with_wss_and_have_no_wildcard(fakes: Fakes, out: io.StringIO, host: str) -> None:
    fakes.certificate = {"Status": "ISSUED", "DomainName": host}
    with pytest.raises(FrontCheckError, match="certificate host") as error:
        run(fakes, out)
    assert not host or host not in str(error.value).replace("'wss.'", "")


def test_no_describe_certificate_output_is_printed(fakes: Fakes, out: io.StringIO) -> None:
    fakes.certificate = {"Status": "ISSUED", "DomainName": HOST, "Serial": "ab:cd:ef", "Issuer": "Example CA"}
    run(fakes, out)
    assert "Example CA" not in out.getvalue()
    assert "ab:cd:ef" not in out.getvalue()


def test_missing_api_gateway_role_stops_the_deploy(fakes: Fakes, out: io.StringIO) -> None:
    fakes.cloudwatch_role = None
    with pytest.raises(FrontCheckError, match="CloudWatch logging role") as error:
        run(fakes, out)
    assert CW_ROLE not in str(error.value)


def test_missing_api_gateway_role_does_not_stop_a_destroy(fakes: Fakes, out: io.StringIO) -> None:
    fakes.cloudwatch_role = None
    assert run(fakes, out, deploy=False).api_gateway_cloudwatch_role_arn == ""


def test_aws_error_messages_do_not_leak_the_response(fakes: Fakes, out: io.StringIO) -> None:
    del fakes.parameters["/oecalc/dev/ws-certificate-arn"]
    with pytest.raises(FrontCheckError) as error:
        run(fakes, out)
    assert ACCOUNT not in str(error.value)


def test_client_error_on_account_is_a_front_check_error(fakes: Fakes, out: io.StringIO) -> None:
    def deny() -> dict[str, str]:
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": ACCOUNT}}, "GetCallerIdentity")

    fakes.get_caller_identity = deny  # type: ignore[method-assign]
    with pytest.raises(FrontCheckError, match="AccessDenied") as error:
        run(fakes, out)
    assert ACCOUNT not in str(error.value)


@pytest.mark.parametrize("method", ["describe_certificate", "get_account"])
def test_client_errors_of_certificate_and_api_gateway_are_front_check_errors(
    fakes: Fakes, out: io.StringIO, method: str
) -> None:
    def deny(**_: Any) -> dict[str, Any]:
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": ACCOUNT}}, "Call")

    setattr(fakes, method, deny)
    with pytest.raises(FrontCheckError, match="AccessDenied") as error:
        run(fakes, out)
    assert ACCOUNT not in str(error.value)


def test_front_check_error_is_a_script_error() -> None:
    assert issubclass(FrontCheckError, ScriptError)


# main -----------------------------------------------------------------------------------------------------------------


def run_main(
    fakes: Fakes, out: io.StringIO, args: list[str], environ: dict[str, str], tmp_path: Path
) -> tuple[int, str]:
    files = {"GITHUB_OUTPUT": str(tmp_path / "output"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}
    code = front_checks.main(args, environ={**environ, **files}, clients=fakes.clients(), out=out)
    summary = Path(files["GITHUB_STEP_SUMMARY"])
    return code, summary.read_text(encoding="utf-8") if summary.exists() else ""


def test_main_deploy_prints_status_words_only(fakes: Fakes, out: io.StringIO, tmp_path: Path) -> None:
    code, summary = run_main(fakes, out, ["--env", "dev", "--deploy"], BASE_ENV, tmp_path)
    assert code == 0
    visible = "\n".join(line for line in out.getvalue().splitlines() if not line.startswith("::add-mask::"))
    assert not any(value in visible for value in SECRET_VALUES)
    assert "custom domain: set" in summary
    assert not any(value in summary for value in SECRET_VALUES)
    assert not (tmp_path / "output").exists()


def test_main_prod_summary_says_custom_domain_not_used(fakes: Fakes, out: io.StringIO, tmp_path: Path) -> None:
    code, summary = run_main(fakes, out, ["--env", "prod", "--deploy"], BASE_ENV, tmp_path)
    assert code == 0
    assert "custom domain: not used" in summary


def test_main_without_bucket_flag_only_checks_the_account(fakes: Fakes, out: io.StringIO, tmp_path: Path) -> None:
    code, _ = run_main(fakes, out, ["--env", "dev"], {"ROLE_ARN": ROLE_ARN, "AWS_ACCOUNT_ID": ACCOUNT}, tmp_path)
    assert code == 0
    assert fakes.calls == ["sts"]


def test_main_failure_is_an_error_annotation_without_ids(fakes: Fakes, out: io.StringIO, tmp_path: Path) -> None:
    code, _ = run_main(fakes, out, ["--env", "dev", "--deploy"], without("SUPPORT_EMAIL"), tmp_path)
    assert code == 1
    errors = [line for line in out.getvalue().splitlines() if line.startswith("::error::")]
    assert errors
    assert "SUPPORT_EMAIL" in errors[0]
    assert not any(value in errors[0] for value in SECRET_VALUES)


def test_main_rejects_unknown_environment(fakes: Fakes, out: io.StringIO, tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        run_main(fakes, out, ["--env", "staging"], BASE_ENV, tmp_path)


def test_default_clients_use_the_given_region() -> None:
    clients = front_checks.build_clients("us-east-2")
    assert clients.sts.meta.region_name == "us-east-2"


def test_main_builds_clients_when_none_given(monkeypatch: pytest.MonkeyPatch, fakes: Fakes, out: io.StringIO) -> None:
    seen: list[str] = []

    def fake_build(region: str) -> Clients:
        seen.append(region)
        return fakes.clients()

    monkeypatch.setattr(front_checks, "build_clients", fake_build)
    code = front_checks.main(["--env", "dev"], environ={"ROLE_ARN": ROLE_ARN, "AWS_ACCOUNT_ID": ACCOUNT}, out=out)
    assert code == 0
    assert seen == ["us-east-2"]
