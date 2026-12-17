# Functional description

Real-time calculator: baseline, live sessions and monitoring and the webpage integration in dev. Two environments, `dev` and `prod`, region `us-east-2`. Calculations behave the same in both; how users sign in and which clients can connect differ (see "Users and access").

## What the product does today

A small group of people, created by the owner, use the `calc` terminal command to sign in, compute one operation at a
time, keep a live session open and list their past operations. Each operation is stored once per user. An operator can watch
all operations and sessions live from a separate terminal. Batches and workers are not part of this version (see "Not yet
available").

## Users and access

- Users are Cognito users created by an administrator (no self sign-up). The login name is the email address.
- Passwords need at least 12 characters with upper case, lower case, a number and a symbol. No MFA, no hosted UI.
- Only signed-in users reach the API. Each user sees only their own operations. There is no anonymous access and no API key.
- A failed sign-in always shows the same generic message, so it does not reveal whether the email or the password was wrong.

### Who can connect, by environment

| | prod | dev |
|---|---|---|
| Users | created by the owner in the pool of this stack | the users of the webpage, in the shared Cognito pool owned by the webpage repository |
| Accepted clients | the `calc` CLI client | only the webpage app client; a token from another pool or another client of the shared pool is refused by the GraphQL API, the WebSocket and the Events API (covered by unit tests and the anchored client filters; refusal of a token from another client of the shared pool has not been exercised in AWS, because no second client exists) |
| `calc`, `calc session`, `calc-ops watch` | work | do not work against dev (future work, see below) |
| Webpage WebSocket address | not available | `wss://wss.<web domain>` (no stage segment); the generated `execute-api` address also still answers |
| Where the browser puts the token | not applicable | the `Authorization` header, or, because browsers cannot set headers on a WebSocket, the query parameter `token` |

A person using the webpage in dev signs in on the page and the page opens the WebSocket on `wss.<web domain>`; calculations, results
and idempotency (same `txId`, same payload, within 24 hours) behave as in `calc session`. Without a valid token the connection is
refused (HTTP 401 in prod; in dev API Gateway answers 403 because the check is done by the authorizer). The REST address
`api.<web domain>` is not affected by this stack.

Limits of dev while it uses the shared pool (owner decision, 2026-10-26): the console tools and the operator watch cannot be used
against dev, because nobody is in the group `ops` of the shared pool and the shared pool has no public client for them. They keep
working against prod, which has its own pool and is not touched by this change.

## Calculations

- Operations: `ADD`, `SUBTRACT`, `MULTIPLY`, `DIVIDE`, with exact decimal arithmetic (no floating point rounding).
- Operands must be finite and not larger than `1e15` in absolute value; otherwise the result is an error `INVALID_OPERAND`.
- Division by zero is not a failure of the system: the calculation is stored and returned with `status = ERROR` and
  `errorCode = DIVIDE_BY_ZERO`, and it appears in the history.
- Results are rounded to 10 decimals (half-even) and trailing zeros are removed: `1 / 3` gives `0.3333333333`, `10 / 2` gives `5`.
- Other error codes: `INVALID_OPERATION`.
- Expressions typed in the CLI have the shape `<a> <op> <b>` with `op` in `+ - * x /` (for example `"3 x 4"`, `"-1.5 + 2"`).
  Any other shape is rejected with a message that names the problem.

## Retries and idempotency

Every calculation carries a transaction id (`txId`, a lowercase UUID v4). Sending the same `txId` with the same payload within
24 hours returns the original result and stores nothing new. Sending the same `txId` with a different payload is rejected
with the error type `IDEMPOTENCY_CONFLICT`. After 24 hours the record expires and a repeat would create a new history row
(accepted, see ADR 0005).

## History

- Returns only the caller's operations, newest first. Default 20 entries, maximum 100; a limit below 1 is rejected.
- `since` (UTC timestamp ending in `Z`) returns only entries after that moment.
- A `nextToken` continues the listing when more entries exist.

## Command line (`calc`)

| Command | Behavior |
|---|---|
| `calc configure --stack <name> [--profile P] [--region R]` | Reads the stack outputs and writes `~/.calc/config.json`. Also accepts `--region --user-pool-id --client-id --graphql-url` without AWS access. |
| `calc login` | Asks for email and password (not echoed); needs no AWS credentials. Stores tokens in `~/.calc/tokens.json` (mode 600). Tokens are refreshed automatically when expired. |
| `calc logout` | Deletes the stored tokens. |
| `calc whoami` | Prints the email and `sub` of the signed-in user. |
| `calc compute "10 / 2" [--tx-id <uuid>] [--verbose]` | Prints the result and the `txId`. |
| `calc history [--last N] [--since ISO] [--verbose]` | Prints a table with date, operation and result or error code, newest first. |
| `calc session` | Opens a live session: prints `Connected (session started <time>)`, then each line typed (`10 / 2`) is calculated and answered with the result and the `txId`, or the error code. `exit` or Ctrl+C leaves. |
| `calc-ops watch` | Operators only. Prints every user's operations and session events as they happen; Ctrl+C stops and prints a summary. |

Exit codes: `0` success, `1` technical error, `2` business error (for example `calc compute "8 / 0"` prints `DIVIDE_BY_ZERO`).
`--verbose` prints the exchanges with tokens and signatures redacted, plus the correlation id.

## Live sessions and monitoring

Three terminals can be used at the same time. Two users each run `calc session`; an operator runs `calc-ops watch`.

- A user in a session sees only their own results, in the same format as `calc compute`. A line that is not an expression is
  rejected locally with a message. Operations from a session are stored like the others (they appear in `calc history`) and obey
  the same idempotency and error rules. If the connection drops, the session reconnects and prints `reconnected`.
- The operator sees one line per event: time, the user as the first 8 characters of the user id followed by `...` (never the email),
  the transport (`graphql` or `websocket`), the expression and its result or error code, and the `txId`; session events show
  `connected` or `disconnected`. Operations from `calc compute` appear too. Each operation is shown once.
- Operators are users of the Cognito group `ops` (the operator is added to the group by hand in the user pool).
  A user who is not in that group is
  refused with "not authorized to watch operations". Users cannot see other users' operations through the monitor.
- Monitoring is best effort: an event that cannot be published is logged and not replayed, and it never affects the calculation.
  If the monitor reconnects it warns that events may have been missed.

## Observability the user can rely on

Every call leaves a structured log with a correlation id (taken from the `x-correlation-id` header when valid, otherwise
generated). A CloudWatch alarm changes state when the calculate function reports errors; no notification is sent. The session and
monitoring functions have no alarms.

## Not yet available

Batches and file upload, WebSocket workers, hardening and chaos checks. Replay of missed
monitoring events and notifications to operators are not available.

Webpage integration, still to do (no effect on what works today): a public console client in the shared pool, the `ops` group and
test users there, the three-console end-to-end check against dev, moving prod to the shared pool, and the WebSocket client of the
webpage itself (the webpage repository turns its calculation check from informational to required after this spec).
