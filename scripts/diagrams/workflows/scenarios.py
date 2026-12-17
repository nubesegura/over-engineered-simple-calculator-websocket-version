"""Scenarios of the pipeline page: which stages run, in which order and how each one ends, per trigger.

Failure scenarios are deduced from the YAML and the scripts it calls, not observed in a run.
"""

from typing import Any

from stages import files, stages

sc: list[dict[str, Any]] = []
CI_JOBS = ("pin", "py", "iac")


def ci(
    via: str,
    fail: str | None = None,
    at: int | None = None,
    note: str | None = None,
    cancel: bool = False,
) -> list[dict[str, Any]]:
    """The three parallel jobs of ci.yml."""
    out: list[dict[str, Any]] = []
    for lane, (i, s) in enumerate(
        (("pin", "ci_pin"), ("py", "ci_py"), ("iac", "ci_iac"))
    ):
        d: dict[str, Any] = {"id": i, "stage": s, "lane": lane, "via": via}
        if cancel:
            d["outcome"] = "canceled"
            d["note"] = (
                "Cancelled: a newer push to the same pull request started a new run."
            )
            d["skip"] = {"pin": [1], "py": [3, 4, 5, 6, 7, 8], "iac": [3, 4, 5]}[i]
        if i == fail:
            d.update(outcome="failed", failAt=at, note=note)
        out.append(d)
    return out


def dep(
    via: str,
    env: str,
    fail: str | None = None,
    at: int | None = None,
    note: str | None = None,
    skipped: bool = False,
    gated: bool = False,
    gate: str | None = None,
    canceled: bool = False,
    notes: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """The reusable deployment, drawn as four parts of its single job."""
    out: list[dict[str, Any]] = []
    prev = list(CI_JOBS)
    dead = skipped or gated
    for n in ("guard", "login", "ship", "smoke"):
        d: dict[str, Any] = {
            "id": "d" + n,
            "stage": "d_" + n,
            "lane": 0,
            "after": prev,
            "via": via,
        }
        if n == "smoke" and env != "dev":
            d["skip"] = [0]  # the authorizer identity check runs in dev only
        if n == "guard" and gate:
            d["note"] = gate
        if notes and n in notes:
            d["note"] = notes[n]
        if dead:
            d.pop("skip", None)
            d["outcome"] = "skipped"
            if gated:
                d["note"] = (
                    "Skipped by the if of the deploy job: the run is a push and the "
                    "repository variable DEPLOY_ON_PUSH is not 'true'."
                )
            elif skipped:
                d["note"] = "Skipped: CI did not pass."
            else:
                d["note"] = "Skipped: the job stopped earlier."
        elif n == "guard" and canceled:
            d.update(
                outcome="canceled",
                note="Cancelled while pending: a newer run joined the deploy-"
                + env
                + " group.",
            )
            dead = True
        elif fail == n:
            d.update(outcome="failed", failAt=at, note=note)
            dead = True
        out.append(d)
        prev = [d["id"]]
    return out


def add(
    id: str,
    group: str,
    title: str,
    desc: str,
    res: str,
    ttype: str,
    tt: str,
    ref: str,
    inputs: list[str],
    entry: str,
    st: list[dict[str, Any]],
) -> None:
    sc.append(
        {
            "id": id,
            "group": group,
            "title": title,
            "desc": desc,
            "result": res,
            "trigger": {
                "type": ttype,
                "title": tt,
                "ref": ref,
                "inputs": inputs,
                "entry": entry,
            },
            "stages": st,
        }
    )


# ------------------------------------------------------------------ pull requests
def pr(id: str, title: str, desc: str, res: str, st: list[dict[str, Any]]) -> None:
    add(
        id,
        "Pull requests (CI)",
        title,
        desc,
        res,
        "pr",
        "Pull request to develop or main",
        "feature branch",
        [],
        "ci.yml",
        st,
    )


pr(
    "pr-ok",
    "Pull request, all green",
    "A pull request to develop or main (opened or updated). A pull request to any other branch starts nothing: ci.yml has no push trigger of its own.",
    "All three gates green. Nothing is deployed; the merge decides what happens next.",
    ci("ci.yml"),
)
pr(
    "pr-pin",
    "Unpinned action",
    "A workflow uses an action by tag (for example @v4) or keeps a pin placeholder.",
    "Red; the other two jobs still finish.",
    ci("ci.yml", "pin", 1, "The grep finds the line and prints it."),
)
pr(
    "pr-ruff",
    "Lint or format fails",
    "ruff finds a rule violation or an unformatted file in src/backend, scripts or tests.",
    "Red; the later Python tasks do not run.",
    ci(
        "ci.yml", "py", 2, "ruff fails; mypy, the tests and the CLI checks are skipped."
    ),
)
pr(
    "pr-imports",
    "Layer rule broken",
    "The domain or the application layer of calc_core imports boto3, Powertools, typer or an outer layer.",
    "Red.",
    ci("ci.yml", "py", 3, "lint-imports reports the broken contract."),
)
pr(
    "pr-tests",
    "Backend tests or coverage fail",
    "A test of calc_core or of a Lambda handler fails, or coverage drops under 85 percent.",
    "Red; the CLI and script checks do not run.",
    ci("ci.yml", "py", 4, "pytest fails or --cov-fail-under=85 stops it."),
)
pr(
    "pr-cli",
    "CLI tests fail",
    "A test of calc or calc-ops in src/cli fails.",
    "Red.",
    ci("ci.yml", "py", 6, "CLI pytest fails."),
)
pr(
    "pr-pages",
    "A diagram page is stale",
    "A workflow, template.yaml or a scene changed but docs/workflows-flow-animation.html or docs/architecture-scenarios.html was not rebuilt.",
    "Red until the page is regenerated with its build.py and committed.",
    ci(
        "ci.yml",
        "py",
        7,
        "tests/unit runs build.py --check of both pages; a stale page fails.",
    ),
)
pr(
    "pr-token",
    "A log could leak the token",
    "An access log format, a log statement of the $connect functions or a logger setting could write the token, the query string or the Authorization header.",
    "Red: the token may travel in the URL in dev, so nothing may log it.",
    ci("ci.yml", "py", 8, "check_token_logging.py prints the findings."),
)
pr(
    "pr-cfn",
    "Template breaks cfn-lint",
    "template.yaml breaks a cfn-lint rule.",
    "Red; sam validate, the handler copy check and checkov do not run.",
    ci("ci.yml", "iac", 2, "cfn-lint fails."),
)
pr(
    "pr-copy",
    "Events handler copies differ",
    "appsync/events/ops_handlers.js was edited without the inline CodeHandlers copy in template.yaml (or the reverse).",
    "Red: the deployed namespace would run other code than the reviewed file.",
    ci("ci.yml", "iac", 4, "The inline block and the file differ."),
)
pr(
    "pr-checkov",
    "checkov finding",
    "A template change raises a checkov check that has no documented skip.",
    "Red.",
    ci("ci.yml", "iac", 5, "checkov fails."),
)
pr(
    "pr-cancel",
    "Newer push cancels the run",
    "A second push to the same pull request while its CI runs (cancel-in-progress is true only for pull requests).",
    "Cancelled; the newer run gives the verdict. Where the cut falls is illustrative.",
    ci("ci.yml", cancel=True),
)

# ------------------------------------------------------------------ deploy dev
# The deploy job of deploy-dev.yml and deploy-prod.yml has
# if: github.event_name == 'workflow_dispatch' || vars.DEPLOY_ON_PUSH == 'true'.
VAR = {
    "push-off": "repository variable DEPLOY_ON_PUSH = false (not 'true')",
    "push-on": "repository variable DEPLOY_ON_PUSH = true",
    "manual": "DEPLOY_ON_PUSH does not matter: a manual run always deploys",
}
GATE = {
    "push-off": None,
    "push-on": "Gate passed: a push, and DEPLOY_ON_PUSH is 'true'.",
    "manual": "Gate passed: a manual run (workflow_dispatch) always deploys.",
}
DV = "deploy-dev.yml > "


def dev(
    id: str,
    title: str,
    desc: str,
    res: str,
    how: str = "manual",
    ref: str = "develop",
    st: list[dict[str, Any]] | None = None,
    **k: Any,
) -> None:
    gated = how == "push-off"
    if not st:
        k.setdefault("gate", GATE[how])
        st = ci(DV + "ci.yml") + dep(DV + "deploy.yml", "dev", gated=gated, **k)
    add(
        id,
        "Deploy DEV",
        title,
        desc,
        res,
        "manual" if how == "manual" else "push",
        "Run Deploy DEV" if how == "manual" else "Push to develop",
        ref,
        [VAR[how]],
        "deploy-dev.yml",
        st,
    )


dev(
    "dev-push",
    "Push to develop: CI only",
    "A merge or push to develop while the repository variable DEPLOY_ON_PUSH is not 'true' (today it is false). ci.yml runs as a called workflow; the if of the deploy job is false.",
    "CI green, nothing deployed. Run Deploy DEV by hand to deploy this commit.",
    how="push-off",
)
dev(
    "dev-push-on",
    "Push to develop, DEPLOY_ON_PUSH true",
    "A merge or push to develop after the owner sets DEPLOY_ON_PUSH to true.",
    "CI, then the dev deployment, as in a manual run.",
    how="push-on",
)
dev(
    "dev-ok",
    "Manual run from develop, all green",
    "Run Deploy DEV from the Actions tab with develop selected (workflow_dispatch has no inputs). ci.yml runs first; the deployment needs all three of its jobs.",
    "stk-useast2-oecalc-ws-dev updated on the shared Cognito pool, with the ws custom domain checked; deletion protection false.",
    notes={
        "ship": "dev: DeletionProtection is always false, whatever the variable says.",
        "smoke": "Every endpoint refuses an anonymous caller.",
    },
)
dev(
    "dev-branch",
    "Manual run from another branch",
    "Run Deploy DEV with a feature branch or main selected.",
    "Red after CI: the branch guard refuses before any AWS call.",
    ref="feature branch",
    fail="guard",
    at=0,
    note="dev:refs/heads/<branch> is not dev:refs/heads/develop.",
)
dev(
    "dev-ci",
    "CI is red: no deployment",
    "A manual run (or a push with DEPLOY_ON_PUSH true) where a gate of ci.yml fails.",
    "Red; the deploy job is skipped and AWS is never reached.",
    st=ci(DV + "ci.yml", "py", 4, "pytest fails.")
    + dep(DV + "deploy.yml", "dev", skipped=True),
)
dev(
    "dev-conf",
    "Missing variable or secret",
    "AWS_REGION, ROLE_ARN or AWS_ACCOUNT_ID is missing in the dev GitHub environment, or AWS_REGION is not us-east-2.",
    "Red before the AWS login; each missing name is printed.",
    fail="guard",
    at=1,
    note="The missing names (or the wrong region) are printed.",
)
dev(
    "dev-acct",
    "Wrong AWS account",
    "The role of ROLE_ARN belongs to another account than AWS_ACCOUNT_ID says.",
    "Red, nothing changed.",
    fail="login",
    at=1,
    note="The caller account differs; it is masked in the log.",
)
dev(
    "dev-params",
    "Parameters file mismatch",
    "parameters/dev.json holds another EnvType than dev.",
    "Red, nothing changed.",
    fail="guard",
    at=3,
    note="EnvType of the file is not dev.",
)
dev(
    "dev-cognito-vars",
    "Shared-mode variables missing",
    "parameters/dev.json selects CognitoMode shared but COGNITO_USER_POOL_ID or COGNITO_APP_CLIENT_ID is missing in the dev environment or does not match its pattern.",
    "Red before any AWS call; the values are never printed.",
    fail="guard",
    at=3,
    note="The missing or malformed variable is named, not its value.",
)
dev(
    "dev-pool",
    "Shared pool not deployed",
    "The webpage repository has not deployed stk-useast2-oecalc-auth-dev, or the client id does not belong to the pool (or the role cannot read them).",
    "Red before sam build; the error names the webpage repository as the missing prerequisite.",
    fail="login",
    at=2,
    note="describe-user-pool or list-user-pool-clients does not find it.",
)
dev(
    "dev-cert",
    "ws certificate not ready",
    "SSM /oecalc/dev/ws-certificate-arn is missing, not a us-east-2 ACM ARN, not ISSUED, or does not cover wss.<domain>.",
    "Red before sam build; the error names the shared-resources repository as the owner.",
    fail="login",
    at=3,
    note="The certificate check fails; the ARN stays masked.",
)
dev(
    "dev-state",
    "Stack busy or rolled back",
    "The dev stack is in an *_IN_PROGRESS state, or in ROLLBACK_COMPLETE after a failed first creation.",
    "Red, nothing changed. Wait, or (ROLLBACK_COMPLETE) the owner deletes the stack and runs again.",
    fail="ship",
    at=0,
    note="describe-stacks returns a state the job refuses to deploy over.",
)
dev(
    "dev-build",
    "sam build fails",
    "A function or the layer cannot be built (for example the Makefile target fails).",
    "Red, nothing changed in AWS.",
    fail="ship",
    at=1,
    note="sam build fails; nothing is uploaded.",
)
dev(
    "dev-deploy",
    "Change set fails",
    "CloudFormation cannot apply the change (a property, a permission of the deployment role, a limit).",
    "Red. CloudFormation rolls an update back to the last good state; a failed first creation ends in ROLLBACK_COMPLETE.",
    fail="ship",
    at=2,
    note="sam deploy prints the failed events and exits non-zero.",
)
dev(
    "dev-authz",
    "Authorizer kept an identity source",
    "With AcceptQueryToken true the template drops IdentitySource, but the deployed authorizer still has one (CloudFormation may keep it on update).",
    "Red: every browser connect with the token in the URL would get 401. The stack stays deployed.",
    fail="smoke",
    at=0,
    note="check_authorizer_identity.py exits 1 (plan B: rename the authorizer logical id).",
)
dev(
    "dev-domain",
    "ws custom domain not refusing",
    "The anonymous upgrade to wss://wss.<domain> is accepted (101), errors (5xx, TLS) or the host does not resolve after the DNS retries (record of shared-resources missing).",
    "Red; the stack stays deployed.",
    fail="smoke",
    at=1,
    note="check_custom_domain.py fails the check.",
)
dev(
    "dev-smoke",
    "Endpoint answers anonymously",
    "After the deployment, an endpoint does not refuse a caller without credentials (for example GraphQL does not answer 401).",
    "Red, but the new stack stays deployed: the smoke test does not roll back.",
    fail="smoke",
    at=4,
    note="Expected 401 without a token; the step stops (set -e) and writes no summary.",
)
dev(
    "dev-realtime",
    "Events real-time accepts anonymous",
    "The Events real-time endpoint answers connection_ack to a connection_init without authorization.",
    "Red, stack stays deployed: a security problem to fix in the Events API auth modes.",
    fail="smoke",
    at=7,
    note="smoke_events_realtime.py exits 1 (accepted).",
)
dev(
    "dev-pending",
    "Pending run replaced",
    "Three deploying runs of Deploy DEV close together (manual, or pushes with DEPLOY_ON_PUSH true), or one while Destroy DEV runs: only one run may wait in the deploy-dev group, so GitHub cancels the older waiting one.",
    "The waiting deployment is cancelled; the newest commit is deployed by its own run. Deduced from the concurrency rules, not observed.",
    canceled=True,
)

# ------------------------------------------------------------------ deploy prod
PV = "deploy-prod.yml > "


def prod(
    id: str,
    title: str,
    desc: str,
    res: str,
    how: str = "manual",
    ref: str = "main",
    st: list[dict[str, Any]] | None = None,
    **k: Any,
) -> None:
    gated = how == "push-off"
    if not st:
        k.setdefault("gate", GATE[how])
        st = ci(PV + "ci.yml") + dep(PV + "deploy.yml", "prod", gated=gated, **k)
    add(
        id,
        "Deploy PROD",
        title,
        desc,
        res,
        "manual" if how == "manual" else "push",
        "Run Deploy PROD" if how == "manual" else "Push to main",
        ref,
        [VAR[how]],
        "deploy-prod.yml",
        st,
    )


prod(
    "prod-push",
    "Push to main: CI only",
    "The release merge from develop to main while DEPLOY_ON_PUSH is not 'true' (today it is false).",
    "CI green, prod not touched. Run Deploy PROD by hand from main to release.",
    how="push-off",
)
prod(
    "prod-push-on",
    "Push to main, DEPLOY_ON_PUSH true",
    "The release merge to main after the owner sets DEPLOY_ON_PUSH to true.",
    "CI, then the prod deployment, as in a manual run.",
    how="push-on",
)
prod(
    "prod-ok",
    "Manual run from main, all green",
    "Run Deploy PROD from the Actions tab with main selected. There are no required reviewers (not available in this organization): the guards and the branch policy of the prod environment are the controls.",
    "stk-useast2-oecalc-ws-prod updated; deletion protection follows ENABLE_DELETION_PROTECTION (true once the owner sets it).",
    notes={
        "ship": "The stack exists: DeletionProtection = ENABLE_DELETION_PROTECTION (default false)."
    },
)
prod(
    "prod-first",
    "First creation of prod",
    "Manual run from main when stk-useast2-oecalc-ws-prod does not exist yet.",
    "Stack created with deletion protection false, so a failed creation can roll back. The owner sets ENABLE_DELETION_PROTECTION=true after verifying it.",
    notes={"ship": "Stack not found: DeletionProtection=false."},
)
prod(
    "prod-guard",
    "Shared pool asked for prod",
    "parameters/prod.json or samconfig.toml selects CognitoMode shared, sets a Cognito id, AcceptQueryToken true or a ws custom domain.",
    "Red before any AWS call: prod keeps its own pool, the header token and no custom domain (template Rules say the same).",
    fail="guard",
    at=4,
    note="check_prod_cognito_guard.py exits 1; ALLOW_PROD_SHARED_POOL is never set.",
)
prod(
    "prod-branch",
    "Manual run from develop",
    "Run Deploy PROD with develop (or any branch but main) selected.",
    "Red after CI: prod is never assumed from another branch.",
    ref="develop",
    fail="guard",
    at=0,
    note="prod:refs/heads/develop is refused.",
)
prod(
    "prod-ci",
    "CI is red: no deployment",
    "A manual run from main where a gate of ci.yml fails.",
    "Red; prod is not touched.",
    st=ci(PV + "ci.yml", "iac", 2, "cfn-lint fails.")
    + dep(PV + "deploy.yml", "prod", skipped=True),
)
prod(
    "prod-smoke",
    "Smoke check fails in prod",
    "The WebSocket upgrade without a token is not refused with 401 or 403.",
    "Red; the stack stays deployed, nothing is rolled back.",
    fail="smoke",
    at=5,
    note="Unexpected status code on the anonymous upgrade.",
)

# ------------------------------------------------------------------ destroy dev
XV = "destroy-dev.yml"


def xd(
    id: str,
    title: str,
    desc: str,
    res: str,
    mode: str,
    confirm: str,
    ref: str = "develop",
    gfail: tuple[int, str] | None = None,
    run: dict[str, Any] | None = None,
) -> None:
    g: dict[str, Any] = {"id": "xg", "stage": "x_guard", "lane": 0, "via": XV}
    r: dict[str, Any] = {
        "id": "xr",
        "stage": "x_run",
        "lane": 0,
        "after": ["xg"],
        "via": XV,
    }
    if gfail:
        g.update(outcome="failed", failAt=gfail[0], note=gfail[1])
        r.update(outcome="skipped", note="Skipped: the guards stopped the job.")
    elif run:
        r.update(run)
    add(
        id,
        "Destroy DEV",
        title,
        desc,
        res,
        "manual",
        "Run Destroy DEV",
        ref,
        ["mode = " + mode, "confirm = " + confirm],
        "destroy-dev.yml",
        [g, r],
    )


xd(
    "x-plan",
    "Plan (default mode)",
    "Run Destroy DEV with the default mode plan.",
    "Nothing deleted. The summary lists every resource of the dev stack.",
    "plan",
    "(empty)",
    run={
        "skip": [1, 2, 3],
        "note": "Only the list runs; the delete steps are skipped (mode is plan).",
    },
)
xd(
    "x-destroy",
    "Destroy with confirmation",
    "mode destroy and the repository name typed in confirm, from develop.",
    "stk-useast2-oecalc-ws-dev and all its resources are deleted; the SAM artifact bucket stays. Redeploy with Deploy DEV.",
    "destroy",
    "<repository name>",
)
xd(
    "x-gone",
    "Destroy when nothing exists",
    "mode destroy, but the dev stack is already gone.",
    "Green: the protection check and the delete are skipped and the stack is confirmed absent.",
    "destroy",
    "<repository name>",
    run={"skip": [1, 2], "note": "Stack not found: nothing to delete."},
)
xd(
    "x-confirm",
    "Wrong confirmation text",
    "mode destroy with an empty or different confirm.",
    "Red before AWS; nothing deleted.",
    "destroy",
    "(anything else)",
    gfail=(0, "confirm is not the repository name."),
)
xd(
    "x-branch",
    "Run from another branch",
    "Run Destroy DEV with main or a feature branch selected.",
    "Red before AWS; nothing deleted.",
    "plan",
    "(empty)",
    ref="main",
    gfail=(0, "Only develop can destroy dev."),
)
xd(
    "x-conf",
    "Missing variable or secret",
    "AWS_REGION, ROLE_ARN or AWS_ACCOUNT_ID is missing in the dev environment.",
    "Red before AWS.",
    "plan",
    "(empty)",
    gfail=(1, "The missing names are printed."),
)
xd(
    "x-acct",
    "Wrong AWS account",
    "The dev role points to another account.",
    "Red, nothing deleted.",
    "destroy",
    "<repository name>",
    gfail=(3, "The caller account differs from AWS_ACCOUNT_ID."),
)
xd(
    "x-protect",
    "Deletion protection is on",
    "The dev user pool or table has deletion protection on (dev deployments always turn it off, so this needs a manual change).",
    "Red before the delete. Redeploy dev from develop and run again.",
    "destroy",
    "<repository name>",
    run={
        "outcome": "failed",
        "failAt": 1,
        "note": "Protection found on; the delete is not attempted.",
    },
)
xd(
    "x-fail",
    "Delete fails",
    "CloudFormation cannot delete a resource, or the wait times out.",
    "Red; the stack may be in DELETE_FAILED and needs a look in the console.",
    "destroy",
    "<repository name>",
    run={
        "outcome": "failed",
        "failAt": 2,
        "note": "stack-delete-complete is never reached.",
    },
)

# ------------------------------------------------------------------ custom rules scan
# A separate workflow on the same pushes and pull requests as CI and the deploy entry points; no job of another
# workflow needs it. Local run on the develop tree (2026-12-02, Checkov 3.4.12, rules v1.2.1): dev and prod both
# PASSED 0 FAILED 0, because template.yaml has no S3 bucket. The red scenarios are deduced from the rules tool.
CR = "custom-rules-scan.yml"
ZERO = (
    "No S3 bucket in template.yaml: the controls match nothing, PASSED 0 and FAILED 0."
)
BUCKET = "Example: an AWS::S3::Bucket added to template.yaml without the setting a control requires."


def cr(
    id: str,
    title: str,
    desc: str,
    res: str,
    ttype: str,
    branch: str,
    env: str,
    run: dict[str, Any] | None = None,
) -> None:
    i: dict[str, Any] = {"id": "scan", "stage": "cr_scan", "lane": 0, "via": CR}
    i.update(run or {"note": ZERO})
    pull = ttype == "pr"
    add(
        id,
        "Custom rules scan",
        title,
        desc,
        res,
        ttype,
        ("Pull request to " if pull else "Push to ") + branch,
        "feature branch" if pull else branch,
        [
            ("target branch " if pull else "pushed branch ")
            + branch
            + " -> environment "
            + env
        ],
        CR,
        [i],
    )


cr(
    "cr-pr-dev",
    "Pull request to develop (dev)",
    "A pull request to develop, opened or updated. It runs next to ci.yml as its own check; the target branch develop selects the dev controls SC-AWS-S3-001 and SC-AWS-S3-003.",
    "Green with zero results (local run 2026-12-02). It blocks the merge only if the owner makes it a required status check.",
    "pr",
    "develop",
    "dev",
)
cr(
    "cr-push-dev",
    "Push to develop (dev)",
    "A merge or push to develop. It runs next to Deploy DEV, which does not wait for it.",
    "Green with zero results; Deploy DEV is not affected either way.",
    "push",
    "develop",
    "dev",
)
cr(
    "cr-pr-main",
    "Pull request to main (prod)",
    "The release pull request from develop to main: the target branch main selects the prod controls SC-AWS-S3-001 to SC-AWS-S3-004.",
    "Green with zero results (local run 2026-12-02).",
    "pr",
    "main",
    "prod",
)
cr(
    "cr-push-main",
    "Push to main (prod)",
    "The release merge or a push to main. It runs next to Deploy PROD, which does not wait for it.",
    "Green with zero results; a red scan would not stop Deploy PROD.",
    "push",
    "main",
    "prod",
)
cr(
    "cr-fail",
    "Control fails, no exception",
    "If an S3 bucket without the setting of a dev control is added to template.yaml and a pull request to develop is opened.",
    "Red: FAILED 1 in the summary with the control and resource (AWS::S3::Bucket.<LogicalId>). Fix the template or request an exception in the rules repository.",
    "pr",
    "develop",
    "dev",
    {
        "outcome": "failed",
        "failAt": 7,
        "note": BUCKET
        + " The failure has no exception, so the job fails after writing the summary.",
    },
)
cr(
    "cr-skip",
    "Inline skip is rejected",
    "The same bucket carries a Metadata checkov skip for the failing control instead of the fix.",
    "Red: REJECTED-SKIP blocks like a failure. Only a central exception can accept it.",
    "pr",
    "develop",
    "dev",
    {
        "outcome": "failed",
        "failAt": 7,
        "note": "The inline skip is counted as REJECTED-SKIP, not as a pass.",
    },
)
cr(
    "cr-except",
    "Failure with a valid exception",
    "The failing bucket has an entry in exceptions.yaml of the rules repository (this repository, branch, control, optional resource, reason, expiry date), present at the commit that RULES_COMMIT of custom-rules-scan.yml points to.",
    "Green: EXCEPTED 1 with its reason and expiry in the summary. A new rules release needs RULES_COMMIT moved to it first.",
    "pr",
    "develop",
    "dev",
    {"note": "The failure matches a valid entry and becomes EXCEPTED."},
)
cr(
    "cr-expired",
    "Exception has expired",
    "The exception of the bucket passed its expiry date (valid through the end of that day, UTC).",
    "Red again, with a note naming the expiry date.",
    "push",
    "develop",
    "dev",
    {
        "outcome": "failed",
        "failAt": 7,
        "note": "The expired entry no longer applies: FAILED, expired exception (<date>).",
    },
)
cr(
    "cr-token",
    "Read token missing or invalid",
    "The secret CHECKOV_RULES_READ_TOKEN is not set in this repository or the organization, has expired, or cannot read the rules repository.",
    "Red before any scan: the rules cannot be checked out. Set the secret (read-only Contents of the rules repository) and run again.",
    "pr",
    "develop",
    "dev",
    {
        "outcome": "failed",
        "failAt": 1,
        "note": "actions/checkout cannot read the private rules repository.",
    },
)
cr(
    "cr-parse",
    "A file Checkov cannot parse",
    "A file of the scanned folder (the repository root) cannot be parsed by Checkov, for example a broken template.",
    "Red with an error and no summary: the scan fails closed so an unreadable file cannot hide a failure.",
    "pr",
    "main",
    "prod",
    {
        "outcome": "failed",
        "failAt": 5,
        "note": "Checkov could not parse a file of the scanned folder; the scan stops.",
    },
)

DATA: dict[str, Any] = {
    "title": "WebSocket version: GitHub Actions pipelines",
    "subtitle": "Six workflows: CI, Deploy DEV, Deploy PROD, the reusable deployment, Destroy DEV and the custom rules scan",
    "asOf": "2026-12-02",
    "source": ".github/workflows/*.yml, scripts/smoke_events_realtime.py and the custom Checkov rules tool at its pinned commit (working tree, develop)",
    "files": files,
    "stages": stages,
    "scenarios": sc,
}
