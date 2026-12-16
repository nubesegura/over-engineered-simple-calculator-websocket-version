"""Deploy orchestration of the root stack and its nested stacks (requirements 9.2, 9.5, 14.3, 14.4).

``deploy --env <env> --mode <mode>`` runs, in this order:

1. the front checks (``front_checks.run_front_checks``, called again in this process; nothing is persisted);
2. the layer build (``cfn_build``) and the packaging (``cfn_package``);
3. one root change set (nested stacks included), the guard (``cfn_guard``) and the integrity check;
4. only in mode ``deploy``: execute, harden prod, check the outputs, smoke test and, in dev,
   ``check-nested-policy``.

Modes: ``deploy``; ``review-only`` (dev only) and ``evidence`` (dev and prod; never run against prod in spec 001)
stop after the checks, delete the change set (and the empty stack a first create leaves), record the result in the
run summary and run no smoke test. Both also record whether ``AlertsEmailSubscription`` appears as a change.

``check-nested-policy --env dev`` is the dev rehearsal of the prod nested stack policies: set, read back, restore
allow-all.

Every identifier is masked before use. Messages and the summary carry logical ids, types, actions and status words
only; the output of AWS and ``sam`` calls is never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

import cfn_build
import cfn_guard
import cfn_package
import front_checks
import smoke_test
from cfn_params import build_parameters
from front_checks import Clients, RuntimeValues
from iac_common import (
    CLOUDFORMATION_DIR,
    ENVIRONMENTS,
    PageLimitError,
    ScriptError,
    aws_client,
    aws_error_code,
    load_parameters,
    load_registry,
    paginate,
)
from mask import Masker

MODES = ("deploy", "review-only", "evidence")
CAPABILITIES = ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM", "CAPABILITY_AUTO_EXPAND"]
OK_TO_UPDATE = frozenset({"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"})
EMPTY_CHANGE_SET_REASONS = ("didn't contain changes", "No updates are to be performed")
OUTPUT_KEYS = (
    "Region",
    "UserPoolId",
    "UserPoolClientId",
    "GraphQlUrl",
    "WebSocketUrl",
    "EventsHttpDomain",
    "EventsRealtimeDomain",
)
CUSTOM_URL_KEY = "WebSocketCustomUrl"
UNMASKED_OUTPUTS = frozenset({"Region"})
SUBSCRIPTION_ID = "AlertsEmailSubscription"
STACK_TYPE = "AWS::CloudFormation::Stack"
MAX_PAGES = 100
ROOT_POLICY = "root"
NESTED_POLICY_STACKS = ("DataStack", "SecurityStack")
ALLOW_ALL_POLICY = json.dumps(
    {"Statement": [{"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"}]}
)
POLL_SECONDS = 15
MAX_POLLS = 240  # one hour, the timeout of the deploy job

Sleep = Callable[[float], None]
Report = Callable[[str], None]


@dataclass(frozen=True)
class Services:
    """The AWS clients of a run (replaced by fakes in tests)."""

    front: Clients
    cfn: Any
    s3: Any


@dataclass(frozen=True)
class Hooks:
    """The side-effect steps of a run; tests replace them so that nothing builds, packages or connects."""

    build: Callable[[], Path] = cfn_build.build_layer
    package: Callable[..., cfn_package.PackageResult] = cfn_package.package
    probe: smoke_test.Probe = smoke_test.upgrade_status
    sleep: Sleep = time.sleep


@dataclass(frozen=True)
class _Target:
    env: str
    stack_name: str
    base: Path


def check_mode(env: str, mode: str) -> None:
    """The mode is known and ``review-only`` is dev only (requirement 14.3)."""
    if env not in ENVIRONMENTS:
        raise ScriptError("environment must be dev or prod")
    if mode not in MODES:
        raise ScriptError(f"mode must be one of: {', '.join(MODES)}")
    if mode == "review-only" and env != "dev":
        raise ScriptError("review-only is only available for dev")


def _target(env: str, base: Path) -> _Target:
    registry = load_registry(base / "templates" / "stacks.json")
    return _Target(env, str(registry["environments"][env]["rootStack"]), base)


def stack_status(cfn: Any, name: str) -> str | None:
    """The status of a stack, or ``None`` when it does not exist."""
    try:
        return str(cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"])
    except ClientError as exc:
        if aws_error_code(exc) == "ValidationError" and "does not exist" in str(exc):
            return None
        raise ScriptError(f"cannot read the stack status ({aws_error_code(exc)})") from None
    except BotoCoreError as exc:
        raise ScriptError(f"cannot read the stack status ({aws_error_code(exc)})") from None


def wait_stack(cfn: Any, name: str, accepted: frozenset[str], sleep: Sleep) -> None:
    """Poll until the stack leaves ``*_IN_PROGRESS``; it must end in an accepted status."""
    for _ in range(MAX_POLLS):
        status = stack_status(cfn, name)
        if status is not None and not status.endswith("_IN_PROGRESS"):
            if status not in accepted:
                raise ScriptError(f"the stack ended in {status}")
            return
        sleep(POLL_SECONDS)
    raise ScriptError("timed out waiting for the stack")


def runtime_parameters(values: RuntimeValues) -> dict[str, str]:
    """The root parameters that come from the front checks (empty strings are valid: the custom domain is dev only)."""
    return {
        "WsCertificateArn": values.ws_certificate_arn,
        "WsDomainName": values.ws_domain_name,
        "ApiGatewayCloudWatchRoleArn": values.api_gateway_cloudwatch_role_arn,
        "CognitoUserPoolId": values.cognito_user_pool_id,
        "CognitoAppClientId": values.cognito_app_client_id,
        "CognitoPublicAppClientId": values.cognito_public_app_client_id,
        "SupportEmail": values.support_email,
    }


def _tags(env: str, base: Path) -> list[dict[str, str]]:
    registry = load_registry(base / "templates" / "stacks.json")
    document = json.loads((base / registry["environments"][env]["parameters"]).read_text(encoding="utf-8"))
    tags = document.get("Tags")
    if not isinstance(tags, dict) or not tags:
        raise ScriptError("the parameter file must hold a Tags map")
    return [{"Key": str(key), "Value": str(value)} for key, value in tags.items()]


def _change_set_name(environ: Mapping[str, str]) -> str:
    run_id = environ.get("GITHUB_RUN_ID", "").strip() or f"local-{uuid.uuid4().hex[:8]}"
    attempt = environ.get("GITHUB_RUN_ATTEMPT", "").strip() or "1"
    return re.sub(r"[^A-Za-z0-9-]", "-", f"deploy-{run_id}-{attempt}")[:128]


def _change_set_type(cfn: Any, target: _Target) -> str:
    status = stack_status(cfn, target.stack_name)
    if status is None or status == "REVIEW_IN_PROGRESS":
        return "CREATE"
    if status in OK_TO_UPDATE:
        return "UPDATE"
    raise ScriptError(f"the root stack is in {status}: investigate it (read-only) before deploying again")


def _create_change_set(
    cfn: Any, target: _Target, name: str, kind: str, packaged: Path, parameters: list[dict[str, str]]
) -> None:
    try:
        cfn.create_change_set(
            StackName=target.stack_name,
            ChangeSetName=name,
            ChangeSetType=kind,
            TemplateBody=packaged.read_text(encoding="utf-8"),
            Parameters=parameters,
            Tags=_tags(target.env, target.base),
            Capabilities=CAPABILITIES,
            IncludeNestedStacks=True,
        )
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot create the change set ({aws_error_code(exc)})") from None


def _wait_change_set(cfn: Any, target: _Target, name: str, sleep: Sleep) -> bool:
    """Wait for the root change set; ``False`` means it holds no changes."""
    for _ in range(MAX_POLLS):
        try:
            page = cfn.describe_change_set(StackName=target.stack_name, ChangeSetName=name)
        except (ClientError, BotoCoreError) as exc:
            raise ScriptError(f"cannot read the change set ({aws_error_code(exc)})") from None
        status = page.get("Status")
        if status == "CREATE_COMPLETE":
            return True
        if status == "FAILED":
            if any(text in str(page.get("StatusReason", "")) for text in EMPTY_CHANGE_SET_REASONS):
                return False
            raise ScriptError("the change set failed")
        sleep(POLL_SECONDS)
    raise ScriptError("timed out waiting for the change set")


def _discard(cfn: Any, target: _Target, name: str, kind: str) -> None:
    """Delete the change set and, after a first create, the empty stack it leaves behind."""
    try:
        cfn.delete_change_set(StackName=target.stack_name, ChangeSetName=name)
        if kind == "CREATE" and stack_status(cfn, target.stack_name) == "REVIEW_IN_PROGRESS":
            cfn.delete_stack(StackName=target.stack_name)
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot delete the change set ({aws_error_code(exc)})") from None


def _discard_quietly(cfn: Any, target: _Target, name: str, kind: str, report: Report) -> None:
    """Cleanup after a refusal; the refusal itself is the error to report."""
    try:
        _discard(cfn, target, name, kind)
    except ScriptError as exc:
        report(f"cleanup after the refusal failed: {exc}")


def _line(change: Mapping[str, Any]) -> str:
    detail = change.get("ResourceChange") or {}
    return (
        f"{detail.get('Action', '-')} {detail.get('LogicalResourceId', '-')} {detail.get('ResourceType', '-')}"
        f" replacement={detail.get('Replacement', '-')}"
    )


def _nested_changes(cfn: Any, changes: Sequence[dict[str, Any]], sleep: Sleep) -> dict[str, list[dict[str, Any]]]:
    """Logical id -> changes of its nested change set (read again; the guard already accepted them)."""
    nested: dict[str, list[dict[str, Any]]] = {}
    for change in changes:
        detail = change.get("ResourceChange") or {}
        if detail.get("ResourceType") == STACK_TYPE and detail.get("ChangeSetId"):
            try:
                children = cfn_guard.describe_all(cfn, str(detail["ChangeSetId"]), None, sleep)
            except cfn_guard.GuardRefusedError as exc:
                raise ScriptError(f"cannot read the nested change set: {'; '.join(exc.violations)}") from None
            nested[str(detail["LogicalResourceId"])] = children
    return nested


def change_lines(changes: Sequence[dict[str, Any]], nested: Mapping[str, Sequence[dict[str, Any]]]) -> list[str]:
    """One line per change (action, logical id, type, replacement); nested lines carry their stack."""
    lines = [_line(change) for change in changes]
    for stack, children in nested.items():
        lines += [f"{stack}: {_line(child)}" for child in children]
    return lines


def subscription_line(nested: Mapping[str, Sequence[dict[str, Any]]]) -> str:
    """Whether ``AlertsEmailSubscription`` is in the change set (design 7.1, open point); no value is read."""
    for change in nested.get("OpsStack", ()):
        detail = change.get("ResourceChange") or {}
        if detail.get("LogicalResourceId") == SUBSCRIPTION_ID:
            action, replacement = detail.get("Action", "-"), detail.get("Replacement", "-")
            return f"{SUBSCRIPTION_ID} in the change set: yes ({action}, replacement={replacement})"
    return f"{SUBSCRIPTION_ID} in the change set: no"


def _guard(cfn: Any, target: _Target, name: str, sleep: Sleep, report: Report) -> list[dict[str, Any]]:
    try:
        result = cfn_guard.check_root_change_set(cfn, target.stack_name, name, sleep)
    except cfn_guard.GuardRefusedError as exc:
        raise ScriptError(f"the change set guard refused the deploy: {'; '.join(exc.violations)}") from None
    for notice in result.notices:
        report(notice)
    return result.changes


def _nested_stack_ids(cfn: Any, root: str, logical_ids: Sequence[str], masker: Masker) -> dict[str, str]:
    """Physical stack ids of the nested stacks by logical id (masked); a missing one fails."""
    found: dict[str, str] = {}
    try:
        for item in paginate(cfn.list_stack_resources, "StackResourceSummaries", max_pages=MAX_PAGES, StackName=root):
            if item.get("ResourceType") == STACK_TYPE and item.get("LogicalResourceId") in logical_ids:
                found[str(item["LogicalResourceId"])] = str(item["PhysicalResourceId"])
    except PageLimitError:
        raise ScriptError("the nested stack listing did not end") from None
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot list the nested stacks ({aws_error_code(exc)})") from None
    missing = [logical for logical in logical_ids if logical not in found]
    if missing:
        raise ScriptError(f"nested stack not found in the root stack: {', '.join(missing)}")
    for value in found.values():
        masker.mask(value)
    return found


def _policy_files(base: Path) -> dict[str, str]:
    mapping = load_registry(base / "templates" / "stacks.json").get("prodStackPolicies")
    wanted = (ROOT_POLICY, *NESTED_POLICY_STACKS)
    if not isinstance(mapping, dict) or any(not isinstance(mapping.get(key), str) for key in wanted):
        raise ScriptError("the stack registry lacks prodStackPolicies")
    return {key: str(mapping[key]) for key in wanted}


def _read_policy(base: Path, file_name: str) -> str:
    try:
        return (base / "templates" / file_name).read_text(encoding="utf-8")
    except OSError:
        raise ScriptError("cannot read a stack policy file") from None


def _apply_policy(cfn: Any, stack: str, policy: str, label: str) -> None:
    """SetStackPolicy, then GetStackPolicy and compare; ``label`` (never the stack id) names the stack."""
    try:
        cfn.set_stack_policy(StackName=stack, StackPolicyBody=policy)
        applied = cfn.get_stack_policy(StackName=stack).get("StackPolicyBody", "")
        same = bool(applied) and json.loads(applied) == json.loads(policy)
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot set the stack policy of {label} ({aws_error_code(exc)})") from None
    except ValueError:
        raise ScriptError(f"the stack policy of {label} is not valid JSON") from None
    if not same:
        raise ScriptError(f"the stack policy of {label} read back differs from the versioned one")


def harden_prod(cfn: Any, target: _Target, masker: Masker) -> list[str]:
    """Termination protection, root policy and nested policies of the prod stacks, each read back."""
    files = _policy_files(target.base)
    policies = {key: _read_policy(target.base, name) for key, name in files.items()}
    try:
        cfn.update_termination_protection(StackName=target.stack_name, EnableTerminationProtection=True)
        protected = cfn.describe_stacks(StackName=target.stack_name)["Stacks"][0].get("EnableTerminationProtection")
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot protect the root stack ({aws_error_code(exc)})") from None
    if not protected:
        raise ScriptError("termination protection is not on after it was set")
    _apply_policy(cfn, target.stack_name, policies[ROOT_POLICY], "the root stack")
    ids = _nested_stack_ids(cfn, target.stack_name, NESTED_POLICY_STACKS, masker)
    for logical in NESTED_POLICY_STACKS:
        _apply_policy(cfn, ids[logical], policies[logical], logical)
    return ["termination protection on, root stack policy attached", "nested stack policies attached and read back"]


def check_nested_policy(env: str, *, cfn: Any, masker: Masker, report: Report, base: Path = CLOUDFORMATION_DIR) -> None:
    """Dev rehearsal of the prod nested policies: set and read them back, then restore allow-all.

    Allow-all is restored even when a policy is refused or differs, so dev stays updatable and destroyable.
    """
    if env != "dev":
        raise ScriptError("the nested policy rehearsal only runs on dev")
    target = _target(env, base)
    files = _policy_files(base)
    policies = {logical: _read_policy(base, files[logical]) for logical in NESTED_POLICY_STACKS}
    if stack_status(cfn, target.stack_name) is None:
        raise ScriptError("the dev root stack was not found: deploy dev first")
    ids = _nested_stack_ids(cfn, target.stack_name, NESTED_POLICY_STACKS, masker)
    failure: ScriptError | None = None
    for logical in NESTED_POLICY_STACKS:
        try:
            _apply_policy(cfn, ids[logical], policies[logical], logical)
            report(f"{logical}: prod policy set and read back")
        except ScriptError as exc:
            failure = failure or exc
    for logical in NESTED_POLICY_STACKS:
        try:
            _apply_policy(cfn, ids[logical], ALLOW_ALL_POLICY, logical)
            report(f"{logical}: allow-all restored")
        except ScriptError as exc:
            failure = failure or exc
    if failure:
        raise failure


def check_outputs(cfn: Any, target: _Target, values: RuntimeValues, masker: Masker) -> dict[str, str]:
    """The root outputs the CLI and the smoke test read; every value is masked before any other use."""
    try:
        stack = cfn.describe_stacks(StackName=target.stack_name)["Stacks"][0]
        outputs = {str(item["OutputKey"]): str(item["OutputValue"]) for item in stack.get("Outputs", [])}
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot read the stack outputs ({aws_error_code(exc)})") from None
    for key, value in outputs.items():
        if key not in UNMASKED_OUTPUTS:
            masker.mask(value)
    required = (*OUTPUT_KEYS, CUSTOM_URL_KEY) if values.ws_domain_name else OUTPUT_KEYS
    missing = [key for key in required if not outputs.get(key)]
    if missing:
        raise ScriptError(f"the root stack lacks the outputs: {', '.join(missing)}")
    if outputs["UserPoolId"] != values.cognito_user_pool_id:
        raise ScriptError("output UserPoolId differs from the configured pool")
    if outputs["UserPoolClientId"] != values.cognito_public_app_client_id:
        raise ScriptError("output UserPoolClientId differs from the configured public client")
    if values.ws_domain_name and outputs[CUSTOM_URL_KEY] != f"wss://{values.ws_domain_name}":
        raise ScriptError(f"output {CUSTOM_URL_KEY} differs from the certificate host")
    return outputs


def _execute(cfn: Any, target: _Target, name: str, kind: str, sleep: Sleep) -> None:
    try:
        cfn.execute_change_set(StackName=target.stack_name, ChangeSetName=name)
    except (ClientError, BotoCoreError) as exc:
        raise ScriptError(f"cannot execute the change set ({aws_error_code(exc)})") from None
    done = "CREATE_COMPLETE" if kind == "CREATE" else "UPDATE_COMPLETE"
    wait_stack(cfn, target.stack_name, frozenset({done}), sleep)


def _review(
    services: Services, target: _Target, name: str, kind: str, packaged: Path, bucket: str, hooks: Hooks, report: Report
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Guard and integrity check of the change set; any refusal deletes it. Returns the root and nested changes."""
    cfn = services.cfn
    try:
        changes = _guard(cfn, target, name, hooks.sleep, report)
        cfn_package.verify_integrity(
            cfn, services.s3, changes=changes, packaged_template=packaged, change_set_type=kind, bucket=bucket
        )
        return changes, _nested_changes(cfn, changes, hooks.sleep)
    except ScriptError:
        _discard_quietly(cfn, target, name, kind, report)
        raise


def deploy(
    env: str,
    mode: str,
    *,
    environ: Mapping[str, str],
    services: Services,
    masker: Masker,
    report: Report,
    hooks: Hooks | None = None,
    base: Path = CLOUDFORMATION_DIR,
    work_dir: Path | None = None,
) -> None:
    """Run one deploy, review or evidence; raises ScriptError on any refusal or failure."""
    hooks = hooks or Hooks()
    check_mode(env, mode)
    values = front_checks.run_front_checks(env, deploy=True, environ=environ, clients=services.front, masker=masker)
    hooks.build()
    with tempfile.TemporaryDirectory(dir=work_dir) as temp:
        packaged = hooks.package(env, bucket=values.artifacts_bucket, work_dir=Path(temp), masker=masker)
        _run_change_set(env, mode, values, packaged.packaged_template, environ, services, masker, report, hooks, base)


def _run_change_set(
    env: str,
    mode: str,
    values: RuntimeValues,
    packaged: Path,
    environ: Mapping[str, str],
    services: Services,
    masker: Masker,
    report: Report,
    hooks: Hooks,
    base: Path,
) -> None:
    cfn = services.cfn
    target = _target(env, base)
    parameters = build_parameters(load_parameters(env, base=base), runtime_parameters(values))
    kind = _change_set_type(cfn, target)
    name = _change_set_name(environ)
    _create_change_set(cfn, target, name, kind, packaged, parameters)
    try:
        has_changes = _wait_change_set(cfn, target, name, hooks.sleep)
    except ScriptError:
        _discard_quietly(cfn, target, name, kind, report)
        raise
    if not has_changes:
        _discard(cfn, target, name, kind)
        report(f"{target.stack_name}: no changes")
        if mode != "deploy":
            report(subscription_line({}))
        return
    changes, nested = _review(services, target, name, kind, packaged, values.artifacts_bucket, hooks, report)
    for line in change_lines(changes, nested):
        report(line)
    report("guard passed, integrity check passed")
    if mode != "deploy":
        report(subscription_line(nested))
        _discard(cfn, target, name, kind)
        report(f"{mode}: change set deleted, nothing executed")
        return
    _execute(cfn, target, name, kind, hooks.sleep)
    report(f"{target.stack_name}: {kind.lower()} complete")
    if env == "prod":
        for line in harden_prod(cfn, target, masker):
            report(line)
    outputs = check_outputs(cfn, target, values, masker)
    report("outputs check passed")
    attempt = smoke_test.run_smoke_test(
        outputs["WebSocketUrl"],
        probe=hooks.probe,
        sleep=hooks.sleep,
        accepted=smoke_test.PROD_STATUSES if env == "prod" else smoke_test.REFUSED_STATUSES,
    )
    report(f"smoke test passed (attempt {attempt}): unauthenticated upgrade refused")
    if env == "dev":
        check_nested_policy(env, cfn=cfn, masker=masker, report=report, base=base)


def _build_services(env: str) -> Services:
    region = str(load_registry()["environments"][env]["region"])
    return Services(
        front=front_checks.build_clients(region),
        cfn=aws_client("cloudformation", region),
        s3=aws_client("s3", region),
    )


def _make_report(masker: Masker, environ: Mapping[str, str]) -> Report:
    """Print each line sanitized and add it to the job summary when the runner provides one."""

    def report(line: str) -> None:
        clean = masker.sanitize(line)
        sys.stdout.write(f"{clean}\n")
        if environ.get("GITHUB_STEP_SUMMARY"):
            masker.write_summary(clean)

    return report


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    services: Services | None = None,
    hooks: Hooks | None = None,
) -> int:
    """Entry point. Returns the exit code: 0 done, 1 refused or failed (the message names the cause, never a value)."""
    parser = argparse.ArgumentParser(description="Deploy orchestration of the root stack")
    commands = parser.add_subparsers(dest="command", required=True)
    deploy_parser = commands.add_parser("deploy", help="deploy, review or record evidence of a change set")
    deploy_parser.add_argument("--env", required=True, choices=ENVIRONMENTS)
    deploy_parser.add_argument("--mode", required=True, choices=MODES)
    policy_parser = commands.add_parser("check-nested-policy", help="dev rehearsal of the prod nested stack policies")
    policy_parser.add_argument("--env", required=True, choices=ENVIRONMENTS)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    masker = Masker(environ=environ)
    report = _make_report(masker, environ)
    try:
        run_services = services or _build_services(args.env)
        if args.command == "deploy":
            deploy(
                args.env, args.mode, environ=environ, services=run_services, masker=masker, report=report, hooks=hooks
            )
        else:
            check_nested_policy(args.env, cfn=run_services.cfn, masker=masker, report=report)
    except ScriptError as error:
        masker.annotate("error", str(error))
        return 1
    except Exception as error:  # noqa: BLE001 - the message of an unexpected error can hold an identifier
        masker.annotate("error", f"unexpected {type(error).__name__} in the {args.command} step")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
