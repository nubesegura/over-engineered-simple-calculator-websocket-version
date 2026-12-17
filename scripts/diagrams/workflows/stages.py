"""Workflow files and stages of the pipeline page: one stage is one job of .github/workflows (or a part of a long job).

Each task names the YAML steps it covers; build.py checks them against the real workflow files.
"""

from typing import Any


def task(
    t: str, do: str, steps: str | list[str], i: str | None = None, always: bool = False
) -> dict[str, Any]:
    d: dict[str, Any] = {
        "t": t,
        "do": do,
        "steps": steps if isinstance(steps, list) else [steps],
    }
    if i:
        d["if"] = i
    if always:
        d["always"] = True
    return d


def stage(
    file: str, job: str, name: str, meta: str, summary: str, tasks: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "file": file,
        "job": job,
        "name": name,
        "meta": meta,
        "summary": summary,
        "tasks": tasks,
    }


CI = "concurrency ci-<ref>; a newer pull request run cancels the older, a run that gates a deployment is never cancelled"
CO = "actions/checkout"
PY = "actions/setup-python"
OIDC = "aws-actions/configure-aws-credentials"
DM = (
    "ubuntu-latest, 30 min, environment: dev|prod, concurrency deploy-<env> (never cancelled); "
    "runs only if the caller allows it: manual run, or push with DEPLOY_ON_PUSH == 'true'"
)
XM = "ubuntu-latest, 90 min, environment: dev, concurrency deploy-dev (shared with the dev deployment)"
SMOKE = "Smoke test (read only)"
PROT = 'Decide deletion protection (off until ENABLE_DELETION_PROTECTION is "true"; prod only)'
DESTROY = "mode is destroy and the stack exists"

SCAN = "Scan with the custom rules"

stages = {
    "ci_pin": stage(
        "ci.yml",
        "pin-check",
        "Actions pinned by SHA",
        "ubuntu-latest, 5 min; " + CI,
        "Refuses any workflow that uses an action by tag or branch instead of a 40-character commit SHA.",
        [
            task("Check out", "Gets the code without keeping the token.", CO),
            task(
                "Refuse unpinned actions",
                "grep over .github/workflows: a pin placeholder or a uses: line without @<40 hex> (local ./ paths exempt) fails the job.",
                "Fail on unresolved SHA placeholders or unpinned actions",
            ),
        ],
    ),
    "ci_py": stage(
        "ci.yml",
        "python",
        "Python quality",
        "ubuntu-latest, 15 min, Python 3.13; " + CI,
        "Lint, types, import rules and tests of calc_core, the four Lambda handlers, the CLI and the repository scripts, plus the token-logging tripwire. No AWS access.",
        [
            task(
                "Check out, set up Python 3.13",
                "Gets the code and Python 3.13 (the Lambda runtime is 3.14; the code is pure Python).",
                [CO, PY],
            ),
            task(
                "Install pinned dependencies",
                "pip 26.2.1, src/backend/requirements-dev.txt, moto for Cognito, PyYAML 6.0.3, PyJWT for the authorizer, and calc_core and the CLI in editable mode.",
                "Install pinned dependencies",
            ),
            task(
                "Run ruff (lint, format)",
                "ruff check and ruff format --check on src/backend, scripts and tests.",
                "Ruff",
            ),
            task(
                "Run mypy, check imports",
                "Strict type check of calc_core, then lint-imports: domain and application must not import boto3, botocore, Powertools or typer, nor the outer layers.",
                ["Mypy (strict)", "Import contracts"],
            ),
            task(
                "Test core and handlers",
                "pytest of calc_core and the calculate, ws_authorizer, ws_handler and ops_publisher handlers; coverage under 85 percent fails.",
                "Pytest with coverage (calc_core and handler, minimum 85 percent)",
            ),
            task(
                "Lint and type-check the CLI",
                "ruff check, ruff format --check and mypy in src/cli.",
                ["CLI ruff", "CLI mypy"],
            ),
            task(
                "Test the CLI", "pytest in src/cli (calc and calc-ops).", "CLI pytest"
            ),
            task(
                "Test and type-check scripts",
                "pytest tests/unit and scripts/e2e/tests (check scripts, template render, parameter overrides, and the --check of the two diagram pages), then mypy --strict on the deployment and check scripts.",
                [
                    "Pytest of repository scripts",
                    "Mypy (strict) of the deployment and check scripts",
                ],
            ),
            task(
                "Check no token is logged",
                "scripts/check_token_logging.py: the access log format and the $connect functions must never log the token, the query string or the Authorization header.",
                "No token or query string in the access log format or the log statements",
            ),
        ],
    ),
    "ci_iac": stage(
        "ci.yml",
        "iac",
        "IaC checks",
        "ubuntu-latest, 15 min, Python 3.13; " + CI,
        "Checks template.yaml offline: cfn-lint, sam validate, the inline Events handler copy and checkov.",
        [
            task(
                "Check out, set up Python 3.13",
                "Gets the code and Python 3.13.",
                [CO, PY],
            ),
            task(
                "Install cfn-lint, SAM, checkov",
                "cfn-lint 1.53.3 and SAM CLI 1.166.2; checkov 3.3.23 in its own virtual environment (its boto3 pin conflicts with SAM).",
                "Install IaC tools",
            ),
            task("Run cfn-lint", "cfn-lint template.yaml.", "cfn-lint"),
            task(
                "Run sam validate --lint",
                "Offline validation in us-east-2 with dummy credentials (the translator only needs a region).",
                "sam validate",
            ),
            task(
                "Compare inline Events handler",
                "The CodeHandlers block of the ops namespace in template.yaml must equal appsync/events/ops_handlers.js (sam package does not upload that code).",
                "Events handler copy matches the template",
            ),
            task(
                "Run checkov",
                "checkov on template.yaml (CloudFormation); a finding without a documented skip fails.",
                "checkov",
            ),
        ],
    ),
    "d_guard": stage(
        "deploy.yml",
        "deploy",
        "Guards before AWS",
        DM,
        "Refuses a wrong branch, a missing setting or a forbidden Cognito setting before any AWS call.",
        [
            task(
                "Check branch matches env",
                "Only develop may deploy dev and only main may deploy prod; any other pair stops the job.",
                "Validate branch for the environment",
            ),
            task(
                "Check variable and secrets",
                "AWS_REGION, ROLE_ARN and AWS_ACCOUNT_ID must exist in the GitHub environment, and AWS_REGION must be us-east-2 (the names carry useast2).",
                "Validate environment configuration",
            ),
            task(
                "Check out, set up Python 3.14",
                "Gets the code and Python 3.14, the Lambda runtime that sam build needs.",
                [CO, PY],
            ),
            task(
                "Build the override list",
                "parameters/<env>.json must say EnvType <env>; scripts/param_overrides.py adds the allowed keys of the file (CognitoMode, AcceptQueryToken, WsBaseDomain). dev in shared mode adds the pool and client ids of the variables COGNITO_USER_POOL_ID and COGNITO_APP_CLIENT_ID, checked and masked.",
                "Read the environment parameters",
            ),
            task(
                "Prod guard (shared pool)",
                "scripts/check_prod_cognito_guard.py: outside dev, shared mode, a Cognito id, the ws custom domain or AcceptQueryToken true stop the job (ALLOW_PROD_SHARED_POOL is never set); bad keys or values fail everywhere.",
                "Prod guard (no shared Cognito pool outside dev)",
            ),
            task(
                "Install SAM CLI",
                "pip 26.2.1, aws-sam-cli 1.166.2 and websockets 17.2 (for the real-time smoke check).",
                "Install SAM CLI",
            ),
        ],
    ),
    "d_login": stage(
        "deploy.yml",
        "deploy",
        "Login and prerequisites",
        DM,
        "Logs in with OIDC, checks the account, then reads (never writes) what other repositories must have deployed first.",
        [
            task(
                "Log in to AWS (OIDC)",
                "Assumes the role of secret ROLE_ARN with a short-lived token (session gha-oecalc-ws-deploy-<env>). The role is not created by this repository.",
                OIDC,
            ),
            task(
                "Check AWS account",
                "sts get-caller-identity must return AWS_ACCOUNT_ID; the account number is masked in the log.",
                "Verify target AWS account",
            ),
            task(
                "Check the shared pool exists",
                "Shared mode only (dev): describe-user-pool and list-user-pool-clients must find the pool and the client of the webpage stack stk-useast2-oecalc-auth-<env>; own mode prints nothing to check.",
                "Check the shared Cognito pool exists (dev, shared mode)",
            ),
            task(
                "Check the ws certificate",
                "Only with WsBaseDomain (dev): the ARN in SSM /oecalc/<env>/ws-certificate-arn (shared-resources) must be a us-east-2 ACM certificate, ISSUED, covering wss.<domain>; it is masked and passed to sam deploy.",
                "Check the ws certificate covers the ws host (dev)",
            ),
        ],
    ),
    "d_ship": stage(
        "deploy.yml",
        "deploy",
        "Build and deploy (SAM)",
        DM,
        "Decides the deletion protection from the stack state, builds and deploys the one stack of the environment.",
        [
            task(
                "Decide deletion protection",
                "describe-stacks: not found means false; ROLLBACK_COMPLETE or *_IN_PROGRESS stops the job; otherwise the variable ENABLE_DELETION_PROTECTION (default false). dev is always false.",
                PROT,
            ),
            task(
                "Run sam build",
                "Builds the four functions and the calc_core layer (Makefile target build-CoreLayer), arm64.",
                "sam build",
            ),
            task(
                "Run sam deploy",
                "Adds DeletionProtection and WsCertificateArn to the override list, runs the prod guard a second time on the final list, then sam deploy --config-env <env> without confirmation. An empty change set is not an error.",
                "sam deploy",
            ),
        ],
    ),
    "d_smoke": stage(
        "deploy.yml",
        "deploy",
        "Post-deploy checks",
        DM,
        "Read-only checks of the deployed stack: the authorizer identity source (dev), the ws custom domain (when it exists), then the smoke test (set -euo pipefail) that every public endpoint refuses a caller without credentials.",
        [
            task(
                "Authorizer has no identity src",
                "dev with AcceptQueryToken true: get-authorizers piped to scripts/check_authorizer_identity.py; an identity source left in place would refuse every query-token connect.",
                "Check the authorizer has no identity source",
                "environment is dev",
            ),
            task(
                "Check the ws custom domain",
                "Only when the output WebSocketCustomUrl exists: scripts/check_custom_domain.py needs 401 or 403 on an anonymous upgrade to wss://wss.<domain> (DNS retried) and prints the status of api.<domain>.",
                "Check the ws custom domain",
            ),
            task(
                "Check stack outputs",
                "UserPoolId, UserPoolClientId, GraphQlUrl, TableCalculations, WebSocketUrl, EventsHttpDomain and EventsRealtimeDomain must exist.",
                SMOKE,
            ),
            task(
                "Check calculate function",
                "lambda get-function: fnc-useast2-oecalc-ws-calculate-<env> must be Active, python3.14, arm64.",
                SMOKE,
            ),
            task(
                "GraphQL without token: 401",
                "POST { __typename } to GraphQlUrl without Authorization must answer HTTP 401.",
                SMOKE,
            ),
            task(
                "WebSocket anonymous: refused",
                "An upgrade request to WebSocketUrl without Authorization must answer 401 or 403.",
                SMOKE,
            ),
            task(
                "Unsigned publish: refused",
                "POST to https://<events http domain>/event without SigV4 must answer 401 or 403.",
                SMOKE,
            ),
            task(
                "Events real-time refuses",
                "scripts/smoke_events_realtime.py sends connection_init without auth and requires connection_error or a close.",
                SMOKE,
            ),
            task(
                "Write the job summary",
                "Stack, deletion protection and each smoke result in the run summary.",
                SMOKE,
            ),
        ],
    ),
    "x_guard": stage(
        "destroy-dev.yml",
        "destroy",
        "Guards and AWS login",
        XM,
        "Checks the branch, the typed confirmation and the dev settings, then logs in and checks the account.",
        [
            task(
                "Check branch and confirmation",
                "Only develop; in mode destroy, confirm must equal the repository name.",
                "Validate the request",
            ),
            task(
                "Check variable and secrets",
                "AWS_REGION, ROLE_ARN and AWS_ACCOUNT_ID must exist in the dev environment; AWS_REGION must be us-east-2.",
                "Validate environment configuration",
            ),
            task(
                "Log in to AWS (OIDC)",
                "Assumes the dev deployment role (session gha-oecalc-ws-destroy-dev).",
                OIDC,
            ),
            task(
                "Check AWS account",
                "The caller account must be AWS_ACCOUNT_ID of dev; it is masked in the log.",
                "Verify target AWS account",
            ),
        ],
    ),
    "x_run": stage(
        "destroy-dev.yml",
        "destroy",
        "Plan and destroy dev",
        XM,
        "Always lists what would go; deletes stk-useast2-oecalc-ws-dev only in mode destroy. The SAM artifact bucket is shared and kept.",
        [
            task(
                "List what would be deleted",
                "Reads the stack status and writes every resource (type, logical and physical id) in the summary. Read-only.",
                "List what would be deleted",
            ),
            task(
                "Check protection is off",
                "The user pool and the calculations table must have deletion protection off; otherwise stop before CloudFormation would end in DELETE_FAILED.",
                "Check deletion protection is off",
                DESTROY,
            ),
            task(
                "Delete the stack",
                "delete-stack, then wait for stack-delete-complete.",
                "Delete the stack",
                DESTROY,
            ),
            task(
                "Verify the stack is gone",
                "describe-stacks must say the stack is not found; the result goes to the summary.",
                "Verify the stack is gone",
                "mode is destroy",
            ),
        ],
    ),
    "cr_scan": stage(
        "custom-rules-scan.yml",
        "custom-rules-scan",
        "Custom rules scan",
        "ubuntu-latest, 15 min; runs the custom Checkov rules tool (pinned by commit)",
        "Scans the repository root (template.yaml) with only the organization custom Checkov controls of the target environment and blocks on a failure without a valid exception. No AWS access; no deploy workflow waits for it.",
        [
            task(
                "Check out this repository",
                "Gets this repository into app/, without keeping the credentials.",
                "Check out this repository",
            ),
            task(
                "Check out rules (read token)",
                "Clones the private rules repository at the pinned commit of v1.2.1 with the secret CHECKOV_RULES_READ_TOKEN; a missing or invalid token fails here.",
                "Check out the rules",
            ),
            task(
                "Set up Python 3.12",
                "Python 3.12 with the pip cache of the rules requirements.",
                "Set up Python",
            ),
            task(
                "Install Checkov 3.4.12",
                "pip install of the requirements of the rules repository (Checkov 3.4.12).",
                "Install Checkov",
            ),
            task(
                "Resolve the environment",
                "custom_scan resolve-env: on a pull request the target branch decides, on a push the pushed branch. develop = dev, main = prod. Another branch would use dev with a notice, but these triggers only start on develop and main.",
                "Resolve the environment",
            ),
            task(
                "Scan with env controls only",
                "custom_scan scan runs Checkov on the repository root (SCAN_DIRECTORY .) with only the custom controls of the environment (dev: SC-AWS-S3-001, 003; prod: 001 to 004); built-in checks do not run. template.yaml has no S3 bucket, so today nothing matches. A file Checkov cannot parse stops the scan with an error.",
                SCAN,
            ),
            task(
                "Match central exceptions",
                "A FAILED result, or a REJECTED-SKIP (an inline Checkov skip is not accepted), becomes EXCEPTED only with a valid entry in exceptions.yaml of the rules repository at the pinned commit; an expired entry blocks again.",
                SCAN,
            ),
            task(
                "Write summary, give verdict",
                "Job summary with the rules version, branch, environment and PASSED / FAILED / EXCEPTED / REJECTED-SKIP counts; any FAILED or REJECTED-SKIP left fails the job. No applicable control or no matching resource is green.",
                SCAN,
            ),
        ],
    ),
}

files = {
    "ci.yml": {
        "role": "Quality gates: Python code, CLI, scripts and the SAM template. It never touches AWS.",
        "triggers": [
            "pull request to develop or main",
            "called by deploy-dev.yml and deploy-prod.yml",
        ],
    },
    "deploy-dev.yml": {
        "role": "Entry point of dev: runs CI, then the reusable deployment with environment dev when the run is manual or DEPLOY_ON_PUSH is 'true'.",
        "triggers": [
            "push to develop: CI only, unless the repository variable DEPLOY_ON_PUSH is 'true'",
            "manual (no inputs): CI, then always the deployment; it refuses any branch but develop",
        ],
    },
    "deploy-prod.yml": {
        "role": "Entry point of prod: runs CI, then the reusable deployment with environment prod when the run is manual or DEPLOY_ON_PUSH is 'true'. No required reviewers (not available in this organization); the prod environment admits main only.",
        "triggers": [
            "push to main: CI only, unless the repository variable DEPLOY_ON_PUSH is 'true'",
            "manual (no inputs): CI, then always the deployment; it refuses any branch but main",
        ],
    },
    "deploy.yml": {
        "role": "The reusable deployment of one environment (one job): guards and the prod guard, OIDC login, read-only prerequisite checks (shared Cognito pool, ws certificate), sam build, sam deploy, post-deploy checks and the smoke test.",
        "triggers": ["called by deploy-dev.yml (dev) and deploy-prod.yml (prod)"],
    },
    "destroy-dev.yml": {
        "role": "Manual teardown of the dev stack: plan by default, typed confirmation to destroy. prod has no destroy workflow.",
        "triggers": ["manual (inputs mode, confirm), from develop only"],
    },
    "custom-rules-scan.yml": {
        "role": "Organization custom Checkov rules on template.yaml: runs the rules tool of the rules repository at v1.2.1. Separate from the deploys: nothing waits for it; it blocks a merge only if it is a required status check.",
        "triggers": [
            "pull request to develop or main",
            "push to develop or main",
        ],
    },
}
