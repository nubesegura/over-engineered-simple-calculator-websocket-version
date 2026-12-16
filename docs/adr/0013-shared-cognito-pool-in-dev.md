# ADR 0013: Shared Cognito pool in dev, browser token transport and prod guard

Status: accepted, 2026-10-27, owner decisions of 2026-10-25 and 2026-10-26. Partly supersedes ADR 0003 for dev.

## Context
The webpage repository owns a Cognito user pool per environment (stack `stk-useast2-oecalc-auth-<env>`) with admin-created users and
a confidential app client. The webpage must reach this backend over WebSocket with the users it already has, without changes in the
webpage repository. Until then this stack created its own pool, a public app client for the `calc` CLI and the group `ops`. A
browser cannot set an `Authorization` header on a WebSocket, so it needs another way to send the ID token.

## Decision
- **Two modes, one template.** The parameter `CognitoMode` is `own` (default; the stack creates the pool, the public client and the
  group `ops`) or `shared` (none of the three is created; the pool and the one app client come from `CognitoUserPoolId` and
  `CognitoAppClientId`). Dev runs `shared` (`parameters/dev.json`); prod stays `own` (`parameters/prod.json`). The outputs
  `UserPoolId` and `UserPoolClientId` exist in both modes and return the effective values.
- **Only the webpage app client is accepted**, by the three entry points: the GraphQL API (`AppIdClientRegex` `^<client id>$`), the
  Events API (the same anchored regex) and the WebSocket authorizer (`aud` equal to the client id). The shared pool also holds
  other clients, so without the filter on the GraphQL API a token of another client would be accepted. ID tokens are kept, because
  the authorizer and the Events handler read `aud` and `cognito:groups`.
- **Identifiers come from the GitHub environment `dev`:** secrets `COGNITO_USER_POOL_ID` and `COGNITO_APP_CLIENT_ID`. They reach the steps only through `env:`, are validated with the same patterns as the template,
  are masked and never written to a repository file. A rule in the template fails the change set before any resource when the mode
  is `shared` and either identifier is empty. Before `sam build` the workflow checks, read only, that the pool exists and that the
  client belongs to it (`describe-user-pool`, `list-user-pool-clients`; never `describe-user-pool-client`, whose answer carries the
  client secret) and otherwise names the webpage repository and its stack as the missing prerequisite.
- **Deployment order in dev:** shared-resources (certificate, see ADR 0014), then the webpage auth stack, then this stack.
- **Browser token transport.** The authorizer reads the `Authorization` header first (a `Bearer ` prefix is accepted); only when
  the header is absent and the parameter `AcceptQueryToken` is `true` does it read the query parameter `token`. A header that is
  present but invalid or empty is a Deny without trying the query. When `AcceptQueryToken` is `true` the authorizer has no
  `IdentitySource` (listing the header and the query would make API Gateway call the Lambda only when both are present, so every
  client would be refused); when `false` the identity source is the header and API Gateway refuses anonymous connects before
  invoking the Lambda. `AcceptQueryToken` is `true` only in `parameters/dev.json`.
- **Trade-off accepted:** a token in the URL is not logged here (the stage access log is a fixed allowlist of `$context` fields
  without query string or headers, the handlers never log the event, CI greps for it) but may be logged by intermediaries such as
  proxies and browser history. Dev only, ID tokens last one hour. Without an identity source an anonymous connect invokes the
  authorizer Lambda in dev; the route setting for `$connect` (2 requests per second, burst 5) is meant to bound that.
- **Prod guard, fail closed.** Prod keeps its own pool until a later spec migrates it. Layers: the template rules
  `ProdSharedPoolNeedsOwnerSwitch` (shared mode in prod needs `AllowProdSharedPool=true`) and `ProdNoQueryToken` (no owner switch);
  `scripts/check_prod_cognito_guard.py` in `deploy.yml` (before the role assumption and again before `sam deploy`) and in
  `deploy.sh`, which refuses shared mode or any Cognito identifier outside dev, in `parameters/<env>.json`, in the
  `parameter_overrides` of `samconfig.toml` and in the override list, unless the variable `ALLOW_PROD_SHARED_POOL` is exactly
  `true`. The variable is never created; no workflow or helper passes `AllowProdSharedPool`. `scripts/param_overrides.py` lets only
  `CognitoMode`, `AcceptQueryToken` and `WsBaseDomain` come from the parameters file and rejects values that could smuggle a second
  parameter.
- **Group name `ops`** is kept and agreed with the webpage repository, so nobody creates a group of that name with another meaning in
  the shared pool.
- **Console access is future work** (public console client in the shared pool, `ops` group and test users there, three-console e2e
  against dev, prod migration). The `ops` check in the Events handler stays in the code.

## Consequences
- The dev update removed the stack's own pool, client, group and test users (no backup; dev only). The shared pool becomes a
  dependency of every sign-in; its deletion protection belongs to the webpage repository.
- While dev runs on the shared pool, `calc`, `calc session` and `calc-ops watch` do not work against dev (the webpage client is
  confidential and nobody is in the group `ops`), and no test user may be created in the shared pool from this repository. They keep working against prod. ADR 0003 describes the own pool,
  which now applies to prod only.
- If the webpage stack is replaced, the variables here must be updated (see `docs/technical.md`).
- Not proven in AWS: that the `$connect` route setting limits anonymous connects (a 30-connection burst gave 403 and 500 answers and
  no 429, so the effect is unknown), whether API Gateway sends the multi-value query form to WebSocket authorizers, and the refusal
  of a token from another client of the shared pool (no second client exists; covered by unit tests and the anchored regex).
