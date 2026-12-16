# ADR 0002: AWS SAM with native AppSync resources

Status: accepted

## Context
The owner chose AWS SAM as the only IaC tool. SAM has a serverless GraphQL shorthand, but it does not expose the API
settings needed here.

## Decision
One `template.yaml` using SAM for the function and layer and native `AWS::AppSync::*` resources for the API, schema, data
sources and resolvers, which allows disabling introspection, depth and resolver limits, explicit log configuration and the
`APPSYNC_JS` runtime. Schema and resolver code live in `graphql/` and are uploaded by `sam package/deploy`. Stack tags are set
in `samconfig.toml`; names follow the pattern of ADR 0012 for each environment.

## Consequences
More verbose template, full control of API properties. The S3 packaging of schema and resolver code is checked at the first
deployment.
