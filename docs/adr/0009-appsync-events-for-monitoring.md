# ADR 0009: AppSync Events for live monitoring, Cognito subscribe restricted to group ops, IAM-only publish

Status: accepted, 2026-10-15

## Context
Operators need to see every user's operations and sessions in near real time. AppSync Events provides managed channels with
WebSocket subscriptions and per-namespace authorization. Naming: `appse` is the acronym of an AppSync Events API
(`appse-useast2-oecalc-ws-ops-<env>`); the namespace and the Cognito group keep the plain name `ops` because clients use them in
channel paths and token claims.

## Decision
One Events API with the namespace `ops` (channels `/ops/operations`, `/ops/errors`, `/ops/sessions`). Publishing is IAM only
(namespace and default publish mode), so users can never publish; only the ops publisher and the WebSocket handler hold
`appsync:EventPublish` on the namespace. Subscribing is Cognito only, for tokens of the CLI app client, and the `onSubscribe`
handler rejects callers without the Cognito group `ops`. The handler code is inline in `template.yaml` (the packaging step does not
upload channel namespace code) and a CI step checks it equals `appsync/events/ops_handlers.js`. Events carry the user as the first 8
characters of the `sub` plus `...`, never the email or the full id.

## Consequences
A normal user can connect to the real-time endpoint but is refused at subscribe. Group membership is read from the ID token, so
adding or removing an operator takes effect at the next sign-in. The real-time endpoint accepts the handshake and refuses at
`connection_init`, which is what the CI smoke check verifies. No WAF is possible on this API (ADR 0011).
