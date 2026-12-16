# ADR 0010: DynamoDB stream publisher, best effort, for both transports

Status: accepted, 2026-10-15

## Context
Operations arrive over two transports (GraphQL and WebSocket) and both store a row in the Calculations table. The monitor must
show both without each path knowing about monitoring, and a monitoring problem must never affect a calculation.

## Decision
Enable a NEW_IMAGE stream on the Calculations table (in place, no replacement) and publish from a stream Lambda
(`fnc-useast2-oecalc-ws-ops-publisher-<env>`) to the Events channels. The mapping reads INSERT records only (batch 10, no batching
window, starting at the latest record, partial batch responses, bisect on error, 3 retries) with an SQS on-failure queue
(`sqs-useast2-oecalc-ws-ops-publisher-dlq-<env>`, SSE-SQS, 14 days). Publishing is best effort with bounded retries inside the
invocation time budget; a publish failure is logged (counts and `txId` only) and does not fail the batch. Only a record that cannot be
parsed is reported as a batch item failure, so events before it are not published twice. Session events are the exception: the WebSocket
handler publishes them directly, with one attempt, because they are not stored.

## Consequences
Monitoring cannot slow or fail a calculation, and both transports are covered by one component. Events lost to a publish failure
are not replayed, and the on-failure queue has no consumer and no alarm (ADR 0011). Stream delivery adds latency; in the three-console run the monitor showed events within 0.21 to 1.70 seconds (minimum to 95th percentile).
