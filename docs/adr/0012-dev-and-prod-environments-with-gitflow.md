# ADR 0012: Dev and prod environments with gitflow

Status: accepted (2026-10-23, owner decision). Supersedes ADR 0007.

## Context
ADR 0007 kept a single `prod` stack deployed from `main`, with no pre-production environment. This repository was previously
`socket-based-live-simple-calculator`; it was renamed to `over-engineered-simple-calculator-websocket-version` and now follows the same
conventions as its sibling repositories (`-aws-ecs-version`, `-aws-sls-version`): a new resource identity and one stack per
environment. The WebSocket and monitoring paths need a place to be tried before they reach prod.

## Decision
- Two environments, `dev` and `prod`, in region `us-east-2`. One SAM template, one stack each: `stk-useast2-oecalc-ws-dev` and
  `stk-useast2-oecalc-ws-prod`. The parameter `EnvType` (`parameters/<env>.json`) is the last segment of every resource name:
  `<acronym>-useast2-oecalc-ws-<descriptor>-<env>`. The WebSocket stage is named after the environment.
- Stack tags per environment in `samconfig.toml`: `team-owner=<team>`, `project-name=over-engineered-calculator`,
  `app-name=calc-websocket`, `repo-name=over-engineered-simple-calculator-websocket-version`, `env-type=<env>`.
- Gitflow: a push to `develop` deploys dev (`deploy-dev.yml`), a push to `main` deploys prod (`deploy-prod.yml`), both through the
  reusable `deploy.yml` after `ci.yml` passes. A deployment from a branch that does not match the environment is refused. Each GitHub
  environment holds the secrets `ROLE_ARN` and `AWS_ACCOUNT_ID` and the variable `AWS_REGION`.
- Tiering: prod has point-in-time recovery on the calculations table, deletion protection (user pool and table; off until the owner sets the
  variable `ENABLE_DELETION_PROTECTION=true`, after the environment is verified) and 90-day log retention. Dev has none of the
  first two and keeps logs 14 days; the template ignores `DeletionProtection` in dev so the stack can always be destroyed.
- The manual workflow `destroy-dev.yml` removes dev (plan mode by default, typed repository name to confirm, only from `develop`).
  There is no destroy workflow for prod.

## Consequences
Changes can be verified in dev before they are merged to `main`. The deployment role of each account must allow the
`stk-useast2-oecalc-ws-*` stacks and the `*-useast2-oecalc-ws-*` resources. Dev adds a small running cost. Cognito is still this
stack's own user pool per environment; sharing identity with the web application is planned work, not part of this decision (done for dev in ADR 0013; prod keeps its own pool).
A stack left in `ROLLBACK_COMPLETE` must be deleted by the owner before the next creation.
