# ADR 0016: Terraform and Terragrunt as a second deploy path for dev

Status: accepted, 2026-12-23. For `dev` with Terraform it replaces the "SAM is the only IaC tool" part of
[ADR 0002](0002-sam-with-native-appsync-resources.md). CloudFormation stays the default, the only path of `prod` and the way back of
`dev`. Number 0015 stays reserved for the per-user live channel.

Update 2026-12-23: the Terraform code is written and merged; `dev` still runs on CloudFormation. The decision is unchanged.

## Context
The same application must be deployable with CloudFormation and with Terraform to compare both. The container version of the family
already builds its Terraform path on shared, versioned blocks. Those blocks have no WebSocket API, no GraphQL API and no Events API, and
four existing ones lack settings used here. The dev environment is live, and both versions use the same resource names.

## Decision
- `IAC_TOOL` selects one tool per run: `cloudformation` (default) or `terraform` (`dev` only). A run first checks which tool owns dev and
  stops before any write if it is the other one.
- Six Terragrunt units (security, data, ops, functions, api, alarms) on shared blocks pinned by tag and commit. Generic pieces are added
  to the shared repository; schema, resolvers, handlers, policy statements and alarm definitions stay here.
- The switch removes the CloudFormation version and creates the Terraform one under the same names, with the owner present.
- The WebSocket stage uses an explicit deployment, triggered by a hash of the inputs that shape the API.
- Each deployment applies the saved plan that was checked. Only the layer version and the WebSocket deployment may be
  replaced; anything else needs a temporary entry by exact address, approved by the owner and removed in the next change.
- The key policy gives the same access, statement by statement, through optional inputs of the shared key block.

## Alternatives considered
- Import the live resources: keeps the data and the addresses, but a stack must release every resource first. Dev holds test data.
- Both versions side by side under other names: no downtime, but the custom domain has one host and cannot be proven that way.
- Automatic deployment of the stage: equal to CloudFormation, but the provider documents it for HTTP APIs only.
- One free-form policy input in the key block: shorter, but any caller could drop the safe statements without notice.

## Consequences
- Two definitions of the same infrastructure must change together while both paths exist.
- Terraform has no automatic rollback. A failed apply is fixed forward when no resource was left damaged; otherwise the owner approves a
  temporary entry in the plan check, or dev is removed and deployed again. Dev is down during that time.
- Removing a WebSocket route needs two deployments; the second one is asked for with the input `redeploy_token`.
- The state holds the alert e-mail and the Cognito ids, but no secret.
- After the switch the API addresses change: the command line, the web page and the DNS target must be updated.
- The accepted differences are listed once, in [architecture.md](../architecture.md), "Accepted differences with CloudFormation".
