# ADR 0011: No WAF, no new alarms and no custom domain for the live paths

Status: accepted, 2026-10-15, owner decisions. Note: the dev WebSocket API now has a custom domain,
`wss.<web domain>`, see ADR 0014; GraphQL, Events and the prod WebSocket API keep the generated endpoints, and the other decisions
(no WAF, no new alarms) stand.

## Context
The live paths add a public WebSocket API and an AppSync Events API. The security design review offered three optional controls.

## Decision
- No WAF: a regional WAF cannot be associated with API Gateway WebSocket APIs or AppSync Events APIs, so it would protect
  only the existing GraphQL API, at about 8 USD per month, which the owner judged out of proportion for a private user base.
  Exposure is limited by the Cognito-only access, the authorizer, the stage throttling and the group check on subscribe.
- No alarms for the new functions, the WebSocket API or the Events API, consistent with the baseline alarm that has no
  notification action. Failures are found in the JSON logs, the on-failure queue and the CI smoke checks.
- No custom domain: clients use the default `execute-api` and AppSync Events endpoints, read from the stack outputs. This was
  the recommended default; the owner did not ask for a domain.

## Consequences
Lower cost and fewer resources, at the price of no automatic detection of failures or abuse in the new paths. Revisit with the
later hardening work: alarms with a notification topic, and a custom domain if endpoints must be stable across stack
re-creation.
