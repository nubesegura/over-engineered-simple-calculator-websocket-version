# ADR 0006: No reserved concurrency

Status: accepted, owner preference

## Context
Reserved concurrency would cap abuse but also cap legitimate use and adds configuration to a tiny project.

## Decision
No reserved concurrency on the calculate function (checkov rule CKV_AWS_115 skipped with this comment). Exposure is limited by
Cognito-only access, query depth limit 5, resolver count limit 10, introspection disabled and a 10 s timeout.

## Consequences
A burst of valid calls from authenticated users is not capped by Lambda; cost stays bounded by the small user base. Revisit
in later hardening.
