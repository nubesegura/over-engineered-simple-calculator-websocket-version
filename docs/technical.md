# Technical documentation

Scope: the calculator, live sessions and monitoring over WebSockets and the webpage integration in dev (shared Cognito pool, browser token transport, custom domain `wss.<web domain>`). Infrastructure inventory and diagram: [architecture.md](architecture.md). Decisions: [adr/](adr/).

## Stack

| Area | Choice |
|---|---|
| IaC | AWS SAM, one `template.yaml`, one stack per environment (`stk-useast2-oecalc-ws-dev` and `stk-useast2-oecalc-ws-prod`), region `us-east-2`, native `AWS::AppSync::*` resources |
| Function runtime | Python 3.14 on arm64, 256 MB, 10 s timeout, X-Ray active, Powertools 3.35.0 (Logger, Tracer, Idempotency) |
| API | AppSync GraphQL, Cognito user pools as default authorization, resolver runtime `APPSYNC_JS` 1.0.0 |
| Live sessions | API Gateway WebSocket API (stage named after the environment, `dev` or `prod`) with a Lambda REQUEST authorizer on `$connect` and one proxy handler Lambda; in dev also a regional custom domain `wss.<web domain>` (ADR 0014) |
| Live monitoring | AppSync Events API, namespace `ops`, fed by a DynamoDB stream Lambda (publisher) and by the session handler |
| Data | DynamoDB on demand, SSE with the AWS managed key, point-in-time recovery on the calculations table (prod only), stream NEW_IMAGE on it |
| Identity | Two modes (ADR 0013). `own` (prod): Cognito user pool (Lite tier), one public app client and the group `ops`. `shared` (dev): the user pool and the one confidential app client of the webpage repository, passed in as parameters; this stack creates no pool, client or group |
| CLI | Python 3.11+, typer, rich, boto3, requests, websockets; commands `calc` and `calc-ops` |
| Quality | ruff, mypy strict, import-linter, pytest (coverage minimum 85 percent), cfn-lint, `sam validate --lint`, checkov |

## Repository layout

```
aws/src/calc_core/                           shared package (domain, application, adapters, config)
aws/src/graphql/schema.graphql, aws/src/graphql/resolvers/history.js
aws/src/appsync/events/ops_handlers.js       Events namespace handlers
aws/src/services/calculate/handler.py        Lambda adapter for Mutation.calculate
aws/src/services/ws_authorizer/handler.py    REQUEST authorizer of the WebSocket $connect route
aws/src/services/ws_handler/handler.py       WebSocket routes: session events and calculate
aws/src/services/ops_publisher/handler.py    DynamoDB stream to Events publisher
cli/calc_cli/                                the `calc` and `calc-ops` commands
scripts/e2e/                                 scripted end-to-end driver, run by hand (see its README)
scripts/diagrams/                            builders of the published diagram pages
scripts/check_custom_domain.py               post-deploy checks of the ws custom domain (read only)
docs/                                        documents, ADRs and diagram pages
```

## Components

- `calc_core.domain`: `engine` (arithmetic), `expression` (parser), `ids` (identifier formats), `models`, `errors`,
  `serialization` (Decimal to float only at the boundary). No cloud imports.
- `calc_core.application`: `use_cases/calculate.py` (`CalculateUseCase`, `CalculateCommand`, `validate_command`) and the
  `ports/calculation_repository.py` port.
- `calc_core.adapters.outbound.dynamodb_calculation_repository`: writes the item with `Decimal` values.
- `calc_core.config.container`: `Settings.from_env()` and `build_calculate_use_case()`; the only wiring point.
- `services/calculate/handler.py`: reads the AppSync event, adds Powertools idempotency and logging, calls the use case,
  maps the result and raises the error types below.
- `calc_core.application.ports.event_publisher` (port) and `calc_core.adapters.outbound.appsync_events_publisher`: publish
  events to the Events HTTP endpoint with a SigV4 signature; `build_event_publisher` in `config.container` wires it.
- `services/ws_authorizer/handler.py`: verifies the Cognito ID token (RS256, JWKS cached per container, `iss`, `aud` = app client,
  `token_use` = `id`, `exp`) and returns Allow with the context `sub` and `subPrefix`; any error returns Deny. The token comes from the
  `Authorization` header (a `Bearer ` prefix is accepted); only when the header is absent and `ACCEPT_QUERY_TOKEN` is `true` (dev) from the
  query parameter `token`. A header that is present but empty or invalid is a Deny without trying the query. The JWKS is refetched at
  most once per cooldown (60 s) for an unknown `kid`. It never logs the event, the headers or the token (decision and reason code only).
- `services/ws_handler/handler.py`: identity comes only from the authorizer context. `$connect` and `$disconnect` publish a
  session event (best effort, one attempt, 1 s); `calculate` parses the body, applies the same use case and Powertools idempotency
  as GraphQL with source `ws` and replies on the connection; any other action gets `UNKNOWN_ACTION`.
- `services/ops_publisher/handler.py`: reads INSERT records of the Calculations stream and publishes them (see "Live monitoring").
- `graphql/resolvers/history.js`: unit resolver for `Query.history` over the Calculations table.
- `appsync/events/ops_handlers.js`: `onPublish` forwards events; `onSubscribe` rejects callers without the group `ops`.
- `calc_cli`: `calc_app.py` (commands; builds an unsigned Cognito client, so login needs no AWS credentials),
  `ops_app.py` (`calc-ops watch`), `common/auth.py` (Cognito sign-in, token refresh), `common/config.py`
  (`~/.calc`, stack outputs), `common/graphql.py`, `common/output.py`, `common/ws_session.py` (WebSocket session, heartbeat,
  reconnect), `common/events_client.py` (Events real-time client used by `calc-ops`).
- Import contracts (`src/backend/calc_core/.importlinter`): domain and application must not import boto3, botocore,
  Powertools or typer; domain does not import application, adapters or config; application does not import adapters or config.
- The layer `lyr-useast2-oecalc-ws-core-<env>` is built by the `build-CoreLayer` target of the `Makefile`. Inside the layer
  artifact the package sits at `python/calc_core` (the folder Lambda adds to the Python path), copied from
  `src/backend/calc_core`. The CLI installs the same package.

## Data model

Table `tb-useast2-oecalc-ws-calculations-<env>`: partition key `userId` (Cognito `sub`), sort key `sk` = `{createdAt}#{txId}`
(`createdAt` is ISO-8601 UTC with milliseconds). Attributes: `txId`, `a`, `b`, `op`, `status`, `source` (`single` for GraphQL, `ws` for the WebSocket session),
`createdAt`, `correlationId`, and when present `result`, `errorCode`, `batchId`. Numbers are stored as `Decimal`.
No email or free text is stored.

Table `tb-useast2-oecalc-ws-idempotency-<env>`: Powertools records, key `id`, TTL attribute `expiration` (24 h).

## API summary (GraphQL, contract in `graphql/schema.graphql`)

| Operation | Input | Output |
|---|---|---|
| `Query.history(limit, nextToken, since)` | limit default 20, max 100, below 1 rejected (`BadRequest`); `since` must end in `Z` | `CalculationPage { items, nextToken }` |
| `Mutation.calculate(input: CalculateInput!)` | `txId`, `a`, `b`, `op` | `Calculation` |

Types: `Calculation` (`txId`, `a`, `b`, `op`, `result`, `status`, `errorCode`, `source`, `batchId`, `createdAt`),
`Operation` (`ADD`, `SUBTRACT`, `MULTIPLY`, `DIVIDE`), `CalcStatus` (`OK`, `ERROR`). Introspection is disabled; query depth is
limited to 5 and resolvers per request to 10. Authorization: Cognito ID token in the `Authorization` header; no API key.

`calculate` error types (exception class names): `INVALID_REQUEST` (malformed input), `IDEMPOTENCY_CONFLICT` (same `txId`,
different payload), `INTERNAL_ERROR` (anything else; detail only in logs). `history` raises `BadRequest` and `InternalError`
from the resolver. Idempotency key: `{sub}:{txId}`; payload validated on `[a, b, op]`.

## WebSocket session

Endpoints: output `WebSocketUrl` (`wss://<api-id>.execute-api.<region>.amazonaws.com/<env>`, both environments) and, in dev only, output
`WebSocketCustomUrl` (`wss://wss.<web domain>`, no stage segment, ADR 0014). The client sends the Cognito ID token in the `Authorization`
header of the upgrade request (a `Bearer ` prefix is accepted). Browsers cannot set that header on a WebSocket, so in dev (parameter
`AcceptQueryToken` = `true`, ADR 0013) the page may send the token as the query parameter `token` instead; prod ignores it. Only
`$connect` is authorized; the stage throttles at 10 requests per second with a burst of 20, and `$connect` has its own route setting of
2 requests per second with a burst of 5 (a shared limit: a flood also makes legitimate connects fail; its effect was not proven in AWS,
see "Known limits"). Without a valid token the upgrade is refused: HTTP 401 in prod (API Gateway checks the header before calling the
Lambda) and 403 in dev (no identity source, so the authorizer answers Deny). The identity of every later message comes from the
authorizer context, never from the message.

Dev matrix measured on 2026-10-26 (status of the upgrade): header only 101; query `token` only 101; neither 403; both valid 101; invalid
header plus valid query 403; invalid query 403.

Route selection is `$request.body.action`. Request (at most 1024 bytes, a JSON object):

```
{"action": "calculate", "txId": "<uuid v4>", "a": 10, "b": 2, "op": "DIVIDE"}
```

`a` and `b` are numbers or numeric strings; `op` is `ADD`, `SUBTRACT`, `MULTIPLY` or `DIVIDE`. Operands that cannot be stored
(more than 38 digits or an extreme exponent) are `INVALID_REQUEST`. The use case, rounding, business errors and idempotency
(`{sub}:{txId}`, 24 h, payload `[a, b, op]`) are the same as in GraphQL, and the row is stored with `source = ws`.

Replies (one JSON text message per request, in the route response):

| Reply | Shape |
|---|---|
| Result | `{"type": "result", "calculation": {txId, a, b, op, result, status, errorCode, source, createdAt}}`; a business error such as division by zero is a result with `status = ERROR` and `errorCode` |
| Error | `{"type": "error", "code": "<code>", "message": "<text>"}` (`message` may be absent) |

Error codes: `INVALID_REQUEST` (malformed body or value), `IDEMPOTENCY_CONFLICT` (same `txId`, different payload), `IN_PROGRESS`
(the same `txId` is still being processed, retry), `INTERNAL_ERROR` (detail only in logs), `UNKNOWN_ACTION` (any action other than
`calculate`, including the heartbeat `{"action": "ping"}` that `calc session` sends every 300 s to keep the connection open; the
client ignores that reply), `UNAUTHORIZED` (the message has no authorizer identity). Client errors never close the connection.

## Live monitoring

Endpoint: outputs `EventsHttpDomain` (publish, IAM only) and `EventsRealtimeDomain` (subscribe, WebSocket sub-protocol
`aws-appsync-event-ws`, Cognito ID token). Channels in the namespace `ops`:

| Channel | Published by | Content |
|---|---|---|
| `/ops/operations` | ops publisher | every stored calculation (both transports) |
| `/ops/errors` | ops publisher | the same events with `status = ERROR` |
| `/ops/sessions` | ws-handler | connect and disconnect of user sessions |

Event shapes (JSON; `user` is the first 8 characters of the Cognito `sub` followed by `...`, never the full id or the email):

```
{"type": "operation", "txId", "user", "a", "b", "op", "result", "errorCode", "status", "transport", "createdAt"}
{"type": "session", "event": "connected" | "disconnected", "user", "connectionId", "ts"}
```

`a`, `b` and `result` are decimal strings; `transport` is `graphql` (source `single`) or `websocket` (source `ws`). An error
operation appears on both `/ops/operations` and `/ops/errors`; `calc-ops watch` subscribes to `/ops/*` and prints each `txId` once.

Authorization: the namespace publishes with IAM only (the two Lambda roles hold `appsync:EventPublish` on the namespace) and
subscribes with Cognito; the API accepts only tokens of this app client. The `onSubscribe` handler allows only callers whose token
has the group `ops`, so a normal user connects but is refused at subscribe. Without a token the real-time endpoint accepts the
handshake and refuses at `connection_init`; the HTTP publish endpoint answers 401.

Publisher failure semantics (ADR 0010): the stream mapping delivers INSERT records only (batch 10, no batching window). Publishing is
best effort: bounded retries inside a time budget (a safety margin of 3 s before the 30 s timeout), failures are logged with counts
and `txId` values only, and a publish problem never fails the batch and never blocks or rolls back a calculation. A record that cannot
be parsed is reported as a batch item failure; Lambda retries from it, bisecting the batch (3 retries), and the batch then goes to the
SQS on-failure queue (metadata only). Events published before that record are not repeated. Events lost to a publish failure are not
replayed. Session events use one attempt of 1 s and never fail `$connect` or `$disconnect`.

## Configuration

Function environment variables (set in `template.yaml`): `TABLE_CALCULATIONS`, `TABLE_IDEMPOTENCY` (both required, read at
cold start), `POWERTOOLS_SERVICE_NAME=calculate`, `LOG_LEVEL=INFO`. The new functions use the same names with their own
`POWERTOOLS_SERVICE_NAME` (`ws-authorizer`, `ws-handler`, `ops-publisher`); the authorizer also has `USER_POOL_ID` and
`APP_CLIENT_ID` (the effective pool and client in either Cognito mode) and, in dev only, `ACCEPT_QUERY_TOKEN=true`; ws-handler and
ops-publisher have `EVENTS_HTTP_DOMAIN`.

Stack outputs: `Region`, `UserPoolId`, `UserPoolClientId` (effective values in either mode), `GraphQlUrl`, `GraphQlRealtimeUrl` (unused),
`TableCalculations`, `WebSocketUrl`, `WebSocketCustomUrl` (only with the custom domain), `EventsHttpDomain`, `EventsRealtimeDomain`.

The CLI needs no AWS credentials to sign in (`InitiateAuth` of the public app client is called unsigned); `calc configure
--stack` still reads the stack outputs and does need AWS access.

CLI files (created by the CLI, mode 600): `~/.calc/config.json` (`region`, `user_pool_id`, `client_id`, `graphql_url` and, when
the stack has them, `websocket_url`, `events_http_domain`, `events_realtime_domain`) and
`~/.calc/tokens.json`. Test users file: `.secrets/test-users-<env>.json` (ignored by git).

## Runbook

### Local checks (no AWS needed)

```
pip install -r aws/src/requirements-dev.txt
pip install -e aws/src/calc_core -e cli
cd aws/src && ruff check . && ruff format --check . && mypy && lint-imports && pytest
cd cli && ruff check . && mypy && pytest
```

### Test users and CLI

The test users of the webpage belong to the webpage repository and are never overwritten here.

```
calc configure --stack stk-useast2-oecalc-ws-dev [--profile P] [--region R]
calc login
calc compute "10 / 2"
calc history --last 5
calc session                      # live WebSocket session: type "10 / 2", "exit" or Ctrl+C to leave
calc-ops watch                    # operator only: live view of every user's operations and sessions
```

The script creates `test-user-1@example.com`, `test-user-2@example.com` and the operator `test-ops@example.com` with random
passwords saved in `.secrets/test-users-<env>.json` (mode 600, never printed) and does nothing for users already listed there. It adds
the operator to the Cognito group `ops`; if the group does not exist yet (stack not deployed) it says so and can be run again.
Run `calc configure --stack stk-useast2-oecalc-ws-<env>` again after a redeployment that adds outputs so the CLI stores the new outputs. To watch,
sign in as the operator (`calc login`) in a separate terminal or `~/.calc` home. `calc session` reconnects after a drop; `calc-ops
watch` reconnects up to 5 times with backoff and warns that events may have been missed.

### Alarm and logs

Alarm `alrm-useast2-oecalc-ws-calculate-errors-<env>`: `Errors` sum greater than 0 in 5 minutes; no action. Check its state in the
CloudWatch console. Logs: `/aws/lambda/fnc-useast2-oecalc-ws-calculate-<env>` (JSON, 90 days in prod, 14 in dev) and `/aws/appsync/apis/<api-id>`
(field log level ERROR, same retention). Traces: X-Ray (API and function).

Live-session logs, all JSON with the same retention: `/aws/lambda/fnc-useast2-oecalc-ws-{authorizer,handler,ops-publisher}-<env>` and the Events
API group `/aws/appsync/apis/<events-api-id>`. The authorizer logs the decision and a reason code, never the token. The publisher
logs `txId` lists for events that were not published; failed stream batches are in the queue
`sqs-useast2-oecalc-ws-ops-publisher-dlq-<env>` (read it in the console; there is no consumer and no alarm).

## End-to-end test

A local scripted session of the real CLI against the deployed stack (20 steps: sign-in, the four operations, business
errors, idempotency, history, isolation between two test users, sign-out), recorded on screen, with the CloudWatch logs
of the run checked for the txIds and for leaked secrets. It runs from the owner's workstation with test users of the environment; it is not part of CI. The driver lives in `scripts/e2e/` (see its README; every
script takes `--env dev|prod`, default dev) and is run by hand.

There is also a three-console mode: user 1 and user 2 each run `calc session` in their own console and the
operator runs `calc-ops watch` in a third one, all at the same time. The check is that the monitor shows every `txId` once, with the
right user and the `websocket` transport, plus the connect and disconnect lines, and that the logs hold no secrets. The driver
scripts and the procedure are in `scripts/e2e/`. Both modes use the CLI and the group `ops`, so they run against prod (own pool) and against a dev
stack in `own` mode, not against dev on the shared pool (future work).

