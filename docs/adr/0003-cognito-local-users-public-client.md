# ADR 0003: Cognito local users and public app client (accepted limits)

Status: accepted. This applies to prod only: dev uses the shared Cognito pool of the
webpage repository and has no public client of its own (see ADR 0013).

## Context
Learning project with a few users created by the owner and a terminal client that cannot keep a secret.

## Decision
Local Cognito users without federation, administrator-only creation, public app client without secret using
`USER_PASSWORD_AUTH` and refresh tokens. Mitigations: 12-character password policy, Cognito lockout, user-existence errors
hidden, token revocation enabled, ID and access tokens 60 minutes, refresh token 30 days, generic sign-in message in the CLI.

## Consequences
Password guessing against Cognito is possible but bounded. A production system should prefer SRP and a federated identity
provider. The alarm has no notification action and the account has no permissions boundary (also accepted).
