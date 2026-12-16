# ADR 0007: Single prod environment deployed by GitHub Actions (superseded)

Status: Superseded by 0012 (dev and prod environments with gitflow). Accepted on 2026-10-14; the text below is kept as history
and describes the state at that date, including the former prod-only stack name.

## Context
The project started with a `dev` stack deployed by the owner with the SAM CLI. The product has a small group of users and one
owner, so a second environment adds cost and drift without a matching benefit.

## Decision
- There is no `dev`: the only stack is the prod stack (tag `env-type=prod`, names ending in `-prod`).
- The `deploy-prod` job of `.github/workflows/ci.yml` deploys on every push to `main`, after the quality and IaC checks pass,
  using the GitHub environment `prod` and an OIDC role (secret `AWS_ROLE_ARN`, no stored access keys). It ends with a read-only
  smoke test.
- The template parameter `DeletionProtection` (user pool and calculations table) is `false` only on the first creation of the
  stack, so a failed creation can roll back, and `true` on every later deployment; the job decides it from the stack status.
- Point-in-time recovery on the calculations table and 90-day log retention reduce the impact of a bad deployment.

## Consequences
Every push to `main` changes production; this risk is accepted by the owner, and the checks, the smoke test and deletion
protection are the controls. A stack left in `ROLLBACK_COMPLETE` must be deleted by the owner before the next creation.
Changes are tried locally and in pull requests (CI checks) only; there is no pre-production environment.
