# ADR 0005: Idempotency with Powertools in the adapter, 24 hour window

Status: accepted

## Context
Retries of `calculate` must not create duplicate history rows, and the same `txId` with a different payload must be rejected.

## Decision
`idempotent_function` of Powertools wraps the use case call in `handler.py`; the use case stays unaware. Key `{sub}:{txId}`,
payload validation on `[a, b, op]`, expiry 24 hours (`IDEMPOTENCY_SECONDS`), records in
`tb-useast2-oecalc-ws-idempotency-<env>` (key `id`, TTL `expiration`). A payload mismatch becomes the error type
`IDEMPOTENCY_CONFLICT`.

## Consequences
Retries within 24 hours are safe. After expiry the same `txId` stores a new row with a new `createdAt` (accepted). The function
role needs Get/Put/Update/Delete on the idempotency table. Error type names are exception class names and are verified at
deployment.
