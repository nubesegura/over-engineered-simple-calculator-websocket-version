# ADR 0008: Lambda REQUEST authorizer for the API Gateway WebSocket API

Status: accepted, 2026-10-15. Note: in dev the authorizer also accepts the token in the query
parameter `token` when no header is sent, see ADR 0013; prod reads the header only.

## Context
Users open a WebSocket session with their Cognito ID token. API Gateway JWT authorizers exist only for HTTP APIs; WebSocket
APIs support only `NONE`, `AWS_IAM` and `CUSTOM` (Lambda) authorization, and authorization runs only on the `$connect` route.
Naming: `apiga` is the acronym of an API Gateway authorizer and `apig` of the API itself (resources `apiga-useast2-oecalc-ws-<env>`
and `apig-useast2-oecalc-ws-<env>`).

## Decision
`$connect` uses a Lambda REQUEST authorizer (`fnc-useast2-oecalc-ws-authorizer-<env>`) that reads the `Authorization` header and
verifies the ID token: RS256 signature against the Cognito JWKS (cached per container), `iss`, `aud` equal to the app client,
`token_use` = `id` and `exp`. Any error, missing header or missing configuration returns Deny (fail closed). On success the
context carries `sub` and the first 8 characters of it; the handler takes identity only from that context. `$disconnect`,
`calculate` and `$default` have no authorizer because the service does not support it; the connection is already authenticated.

## Consequences
A connect costs one extra Lambda invocation. The token is checked once per connection, so a token that expires during a long
session stays valid until the connection closes; the stage throttles messages (10 per second, burst 20). Tokens and headers are
never logged. The same pattern needs revisiting if the API Gateway adds JWT support for WebSocket APIs.
