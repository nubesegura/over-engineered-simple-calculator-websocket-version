"""AWS failures at single call sites are reported as a short error with the code only, never the service message."""

from __future__ import annotations

from typing import Any

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

import cfn_deploy
import cfn_destroy
from cfn_deploy import _Target
from front_checks import RuntimeValues
from iac_common import CLOUDFORMATION_DIR, ScriptError
from mask import Masker

SECRET = "arn:aws:iam::123456789012:role/should-not-leak"
DENIED = ClientError({"Error": {"Code": "AccessDenied", "Message": SECRET}}, "Op")
NETWORK = EndpointConnectionError(endpoint_url="https://example.invalid")


class Failing:
    """Every call raises ``error`` (the stack is always ``name``)."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    def __getattr__(self, name: str) -> Any:
        def call(**_: Any) -> Any:
            raise self.error

        return call


def target() -> _Target:
    return _Target("dev", "example-root", CLOUDFORMATION_DIR)


@pytest.mark.parametrize(
    ("call", "text"),
    [
        (lambda cfn: cfn_deploy.stack_status(cfn, "s"), "cannot read the stack status"),
        (lambda cfn: cfn_deploy._wait_change_set(cfn, target(), "cs", lambda _: None), "cannot read the change set"),
        (
            lambda cfn: cfn_deploy._execute(cfn, target(), "cs", "UPDATE", lambda _: None),
            "cannot execute the change set",
        ),
        (
            lambda cfn: cfn_deploy.check_outputs(cfn, target(), RuntimeValues(), Masker(environ={})),
            "cannot read the stack outputs",
        ),
        (lambda cfn: cfn_deploy.harden_prod(cfn, target(), Masker(environ={})), "cannot protect the root stack"),
    ],
)
@pytest.mark.parametrize("error", [DENIED, NETWORK], ids=["client-error", "botocore-error"])
def test_deploy_wraps_aws_errors_without_the_message(call: Any, text: str, error: Exception) -> None:
    with pytest.raises(ScriptError) as raised:
        call(Failing(error))
    message = str(raised.value)
    assert text in message
    assert SECRET not in message
    assert ("AccessDenied" in message) if isinstance(error, ClientError) else ("EndpointConnectionError" in message)


@pytest.mark.parametrize("error", [DENIED, NETWORK], ids=["client-error", "botocore-error"])
def test_destroy_wraps_lookup_and_delete_errors(error: Exception) -> None:
    code = "AccessDenied" if isinstance(error, ClientError) else "EndpointConnectionError"
    with pytest.raises(cfn_destroy.DestroyError) as lookup:
        cfn_destroy._describe(Failing(error), "s")
    assert str(lookup.value) == f"stack lookup failed ({code})"
    with pytest.raises(cfn_destroy.DestroyError) as listing:
        cfn_destroy._nested_stacks(Failing(error), "s", ["ApiStack"], Masker(environ={}))
    assert str(listing.value) == f"stack resource listing failed ({code})"
