# ADR 0001: Hexagonal layout and shared core layer

Status: accepted

## Context
The same arithmetic, identifiers and use cases are needed by the Lambda functions now and by the CLI and later functions.
Cloud code mixed into business rules would make them hard to test.

## Decision
Package `calc_core` with `domain` (rules), `application` (use cases and ports), `adapters` (DynamoDB) and `config` (composition
root). Import contracts (`.importlinter`, checked by `lint-imports` in CI) forbid boto3, botocore, Powertools and typer in
`domain` and `application`. The Lambda handler is a thin adapter. The package is published as the Lambda layer
`lyr-useast2-oecalc-ws-core-<env>` (built by the `build-CoreLayer` Makefile target) and installed by the CLI.

## Consequences
Business rules are tested without AWS. A layer rebuild is needed when `calc_core` changes. The function relies on the
runtime-provided boto3.
