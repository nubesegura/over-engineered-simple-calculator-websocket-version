# over-engineered-simple-calculator-websocket-version

A real-time calculator on AWS. A terminal client (`calc`) signs in with Cognito, sends operations to an AppSync GraphQL API and lists
the history. Users can also keep a live WebSocket session, and an operator can watch every user's operations and sessions live through
AppSync Events (`calc-ops watch`). It is a sibling of `over-engineered-simple-calculator-aws-ecs-version`, `-aws-sls-version`,
`-webpage` and `-shared-resources`.

## Layout

| Folder | Content |
|---|---|
| `aws/src/` | Backend: `calc_core` (domain, use cases, adapters), the Lambda services, the GraphQL schema and resolver, the AppSync Events handlers |
| `azure/` | Placeholder for a possible future port |
| `cli/` | The `calc` and `calc-ops` commands |
| `scripts/` | Diagram builders, end-to-end drivers and helper checks |
| `docs/` | Functional and technical descriptions, architecture, decisions (`docs/adr/`) and diagram pages |

## Checks (no AWS needed)

```
pip install -r aws/src/requirements-dev.txt
pip install -e aws/src/calc_core -e cli
cd aws/src && ruff check . && ruff format --check . && mypy && lint-imports && pytest
cd cli && ruff check . && mypy && pytest
```

## Usage of `calc`

```
calc configure --stack <stack name>
calc login
calc whoami
calc compute "10 / 2"          # prints 5 and the txId
calc compute "8 / 0"           # prints DIVIDE_BY_ZERO, exit code 2
calc history --last 10 [--since 2026-10-06T00:00:00Z]
calc session                   # live session: type 10 / 2, exit or Ctrl+C to leave
calc logout
calc-ops watch                 # operators only (Cognito group ops)
```

Exit codes: 0 success, 1 technical error, 2 business error. `--verbose` shows redacted exchanges.

## Documentation

[docs/functional.md](docs/functional.md), [docs/technical.md](docs/technical.md), [docs/architecture.md](docs/architecture.md),
[docs/iac-resource-mapping.md](docs/iac-resource-mapping.md) (Terraform and CloudFormation) and the decisions in [docs/adr/](docs/adr/).
