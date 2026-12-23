# Architecture

Scenario animation (open in a browser; works offline): [architecture-scenarios.html](architecture-scenarios.html).
GitHub Actions pipelines (open in a browser; works offline): [workflows-flow-animation.html](workflows-flow-animation.html).
Two environments, `dev` and `prod` (gitflow), region `us-east-2`, one AWS SAM stack per environment named
`stk-useast2-oecalc-ws-<env>`. A push to `develop` deploys dev and a push to `main` deploys prod, both through
`.github/workflows/deploy.yml` after the checks of `ci.yml` pass (ADR 0012); a push deploys only when the repository
variable of that environment is `true` (`DEPLOY_ON_PUSH` for dev, `DEPLOY_PROD_ON_PUSH` for prod; today both `false`: CI only), and a manual run always deploys. Reviewed against
`template.yaml` at the close of specs 001, 007 and 008. See [technical.md](technical.md) for components and runbook and
[adr/](adr/) for decisions.

## Summary

The `calc` CLI signs in against Cognito (`USER_PASSWORD_AUTH`) and calls the AppSync GraphQL API with the ID token.
`Mutation.calculate` is a direct Lambda resolver (idempotency in the adapter, then the use case writes to the Calculations
table); `Query.history` is an `APPSYNC_JS` unit resolver that queries the same table by the caller's `sub`. Logs go to
CloudWatch (90 days of retention in prod, 14 in dev), traces to X-Ray.

Two live paths exist next to GraphQL. Users open a WebSocket session (`calc session`) on API Gateway: a Lambda REQUEST authorizer verifies
the Cognito ID token on `$connect`, and the `calculate` route runs the same use case as GraphQL (source `ws`). Every stored
calculation, from either transport, reaches the DynamoDB stream, and the ops publisher Lambda publishes it to an AppSync Events API
(namespace `ops`, IAM publish only); operators in the Cognito group `ops` watch it with `calc-ops watch`. The WebSocket handler
also publishes session events (`connected`, `disconnected`) to the same API.

The webpage connects in dev. In `shared` Cognito mode (dev) the stack creates no user pool: the GraphQL API, the Events API and
the WebSocket authorizer trust the shared pool of the webpage repository and accept only the webpage app client (ADR 0013). The
authorizer reads the token from the `Authorization` header or, in dev only, from the query parameter `token`. The WebSocket API is also
reachable on a regional custom domain, `wss://wss.<web domain>`, whose certificate and DNS alias record belong to the shared-resources
repository (ADR 0014). Prod keeps its own pool and the generated endpoint. The default execute-api endpoint is still enabled in both
environments.

## Resource inventory

Name pattern `<acronym>-useast2-oecalc-ws-<descriptor>-<env>`; the acronyms include `appse` (AppSync Events API) and `apiga` (API Gateway authorizer), see ADR 0008 and 0009. The channel namespace `ops`, the Cognito group `ops` and the WebSocket stage (the environment name, `dev` or `prod`) keep plain names because clients use them in paths and claims. Tags on every taggable resource (stack tags): `team-owner=<team>`,
`project-name=over-engineered-calculator`, `app-name=calc-websocket`, `repo-name=over-engineered-simple-calculator-websocket-version`, `env-type=<env>`. The tags and the stack name come from the `[dev]` and `[prod]` sections of `samconfig.toml`.

Tiering by environment: prod has point-in-time recovery on the calculations table, deletion protection (off only on the first creation of the stack) and 90-day log retention; dev has no point-in-time recovery, no deletion protection and 14-day log retention. The `Env notes` column describes prod.

Template size: 49 resources declared, 46 in dev (the three `UseOwnPool` resources are not created) and 45 in prod (the four `UseCustomDomain` resources are not created); SAM adds the event source mapping.

Rows and notes marked **[shared pool]** belong to the shared-pool mode. The template has the parameters
`CognitoMode` (`own` default, `shared`), `CognitoUserPoolId` and `CognitoAppClientId` (empty by default, `AllowedPattern` that allows empty
or a well-formed ID), `AllowProdSharedPool` (default `false`), `AcceptQueryToken` (default `false`, `true` only in `parameters/dev.json`),
`WsCertificateArn` and `WsBaseDomain` (plain strings, empty by default and in prod, the certificate filled by the deploy after its ACM
check); the conditions `UseSharedPool`, `UseOwnPool` (the negation of `UseSharedPool`), `AcceptQueryToken` and `UseCustomDomain`
(certificate ARN not empty); and `Rules` that fail the change set before any resource changes: `SharedModeNeedsIds`,
`ProdSharedPoolNeedsOwnerSwitch`, `ProdNoQueryToken`, `CustomDomainNeedsBoth` and `ProdNoCustomDomain`. `parameters/dev.json` is `shared`;
`parameters/prod.json` is `own`. In dev the user pool, the app client and the group `ops` do not exist; the pool, its single app client and
the host come from variables and parameters. The custom domain rows are dev only. The
outputs `UserPoolId` and `UserPoolClientId` exist in both modes and return the effective IDs; `WebSocketUrl` keeps the execute-api URL and
`WebSocketCustomUrl` (dev only, present only with the custom domain) holds `wss://wss.<web domain>`.

| Resource | IaC type | Name (`<env>`) | Purpose | Env notes | Cost note |
|---|---|---|---|---|---|
| User pool | AWS::Cognito::UserPool | cgnp-useast2-oecalc-ws-<env> | Admin-created users, email login | deletion protection ACTIVE (INACTIVE only on the first creation); **[shared pool]** condition `UseOwnPool`: exists in prod; not created in dev (shared mode since 2026-10-26, when dev's own pool and its users were deleted); before a later prod migration drops it, settle the missing `UpdateReplacePolicy` (deletion protection blocks that update by design) | free tier (Lite), pennies |
| App client | AWS::Cognito::UserPoolClient | cgnc-useast2-oecalc-ws-cli-<env> | Public client for `calc` (password flow, refresh) | no secret; **[shared pool]** condition `UseOwnPool` (prod only in practice) | none |
| Shared user pool and webpage client | (not created here: external reference) | pool and client of stack stk-useast2-oecalc-auth-<env> (webpage repository) | **[shared pool]** Identity of dev in shared mode; IDs from the GitHub environment secrets `COGNITO_USER_POOL_ID` and `COGNITO_APP_CLIENT_ID` | owned by the webpage repository; dev only; confidential client, ID token 1 h; the pool, not this stack, holds the users | none here |
| Calculations table | AWS::DynamoDB::Table | tb-useast2-oecalc-ws-calculations-<env> | History; PK `userId`, SK `sk`; on-demand, SSE | PITR on; deletion protection as the user pool; stream NEW_IMAGE feeding the ops publisher; `source` is `single` or `ws` | per request |
| Idempotency table | AWS::DynamoDB::Table | tb-useast2-oecalc-ws-idempotency-<env> | Powertools idempotency records, TTL `expiration` | on-demand | per request |
| Core layer | AWS::Serverless::LayerVersion | lyr-useast2-oecalc-ws-core-<env> | Package `calc_core` at `/opt/python/calc_core` | arm64, python3.14 | none |
| Calculate function | AWS::Serverless::Function | fnc-useast2-oecalc-ws-calculate-<env> | Direct Lambda resolver of `Mutation.calculate` | arm64, python3.14, 256 MB, 10 s (global), active tracing | per invocation |
| Calculate function role | AWS::IAM::Role | iamr-useast2-oecalc-ws-calculate-<env> | Least privilege: log stream and events on its log group, X-Ray write, `PutItem` on Calculations, Get/Put/Update/Delete on Idempotency | no permissions boundary | none |
| Calculate log group | AWS::Logs::LogGroup | /aws/lambda/fnc-useast2-oecalc-ws-calculate-<env> | JSON logs, 90 days (prod; 14 in dev) | AWS path exempt from prefix | ingestion |
| Errors alarm | AWS::CloudWatch::Alarm | alrm-useast2-oecalc-ws-calculate-errors-<env> | Errors > 0 in 5 min, no action | no SNS topic | USD 0.10 |
| GraphQL API | AWS::AppSync::GraphQLApi | gql-useast2-oecalc-ws-<env> | Cognito default auth (ALLOW), X-Ray, field logs ERROR without verbose content | public endpoint, authenticated; introspection DISABLED, query depth limit 5, resolver count limit 10; **[shared pool]** effective pool ID (`!If`) and new `AppIdClientRegex` `^<client id>$` (without it the shared pool's other clients would be accepted) | per query |
| AppSync service role | AWS::IAM::Role | iamr-useast2-oecalc-ws-appsync-<env> | Data sources: `dynamodb:Query` on Calculations, `lambda:InvokeFunction` on calculate | | none |
| AppSync logs role | AWS::IAM::Role | iamr-useast2-oecalc-ws-appsync-logs-<env> | Writes API logs (per API, not account level); scoped to `/aws/appsync/apis/*` (the API id would create a circular dependency) | | none |
| AppSync log group | AWS::Logs::LogGroup | /aws/appsync/apis/<api-id> | Field logs, 90 days in prod, 14 in dev (explicit, otherwise infinite retention) | AWS path exempt | ingestion |
| Schema | AWS::AppSync::GraphQLSchema | (part of the API) | `Calculation`, `CalculationPage`, `CalculateInput`, enums `Operation`, `CalcStatus`, `history`, `calculate`; definition uploaded to S3 by SAM | | none |
| Data sources | AWS::AppSync::DataSource | ds_calculations, ds_calculate | DynamoDB and Lambda | | none |
| Resolvers | AWS::AppSync::Resolver | Query.history, Mutation.calculate | APPSYNC_JS 1.0.0 unit resolver (code in S3); direct Lambda without templates | | none |
| Operator group | AWS::Cognito::UserPoolGroup | ops | Operators allowed to watch live operations | the test operator user is added to the group by hand; **[shared pool]** condition `UseOwnPool`; no `ops` group in the shared pool (monitoring unavailable in dev, future work); the name `ops` is agreed with the webpage repository so nobody creates a group of that name with another meaning | none |
| Authorizer function | AWS::Serverless::Function | fnc-useast2-oecalc-ws-authorizer-<env> | Verifies the Cognito ID token (JWKS, `iss`, `aud`, `token_use`, `exp`); fails closed | arm64, python3.14, 128 MB, 5 s; no VPC, no reserved concurrency; **[shared pool]** env `USER_POOL_ID` and `APP_CLIENT_ID` take the effective IDs; env `ACCEPT_QUERY_TOKEN=true` in dev only; token from the `Authorization` header and, only when `ACCEPT_QUERY_TOKEN` is `true` (dev), from the query parameter `token`; invalid or empty header = Deny; never logs the event; JWKS refetch cooldown for an unknown `kid` | per connect (in dev also anonymous attempts, bounded by the `$connect` throttle) |
| WebSocket handler | AWS::Serverless::Function | fnc-useast2-oecalc-ws-handler-<env> | `$connect` and `$disconnect` (session events), `calculate` (shared use case, idempotency), `$default` | arm64, python3.14, 256 MB, 10 s (global), layer calc_core | per message |
| Ops publisher | AWS::Serverless::Function | fnc-useast2-oecalc-ws-ops-publisher-<env> | DynamoDB stream INSERTs to `/ops/operations` and `/ops/errors` | arm64, python3.14, 256 MB, 30 s, layer calc_core | per batch |
| Stream mapping | AWS::Lambda::EventSourceMapping (SAM event `CalculationsStream`) | (generated) | Calculations stream to the publisher: filter INSERT, batch 10, window 0, `LATEST`, bisect on error, 3 retries, partial batch responses, on-failure SQS | | none |
| Publisher on-failure queue | AWS::SQS::Queue | sqs-useast2-oecalc-ws-ops-publisher-dlq-<env> | Failed stream batches (metadata only); SSE-SQS; 14 days | no consumer | pennies |
| Function roles | AWS::IAM::Role | iamr-useast2-oecalc-ws-authorizer-<env>, iamr-useast2-oecalc-ws-handler-<env>, iamr-useast2-oecalc-ws-ops-publisher-<env> | Least privilege per function: log group and X-Ray write; ws-handler also `PutItem` on Calculations, Get/Put/Update/Delete on Idempotency and `appsync:EventPublish` on the `ops` namespace; publisher also reads the Calculations stream, `EventPublish` on `ops` and `sqs:SendMessage` on its queue | no permissions boundary | none |
| Function log groups | AWS::Logs::LogGroup | /aws/lambda/fnc-useast2-oecalc-ws-{authorizer,handler,ops-publisher}-<env> | JSON logs, 90 days (prod; 14 in dev) | | ingestion |
| WebSocket API | AWS::ApiGatewayV2::Api | apig-useast2-oecalc-ws-<env> | User sessions; route selection `$request.body.action` | default execute-api endpoint still enabled in both environments (`DisableExecuteApiEndpoint` is `false` on the dev API, checked 2026-10-27; owner decision open; the template does not set the property); no WAF; no alarms; **[shared pool]** dev also answers on the custom domain; AWS WAF cannot attach to a WebSocket API (prod WAF needs a fronting layer, later) | per message and connection minute |
| WebSocket stage | AWS::ApiGatewayV2::Stage | `<env>` (the environment name) | Auto deploy; throttling 10 rps, burst 20; access log format without the Authorization header; execution logging level ERROR, no data trace | the log group stays empty (see the technical document); **[shared pool]** access log format fixed as an allowlist of `$context` fields without query string or headers (in dev the token may travel in the query), data trace stays off; `RouteSettings` for `$connect`: 2 requests/s, burst 5 (both environments; configured, but its effect on anonymous connects was NOT proven: a dev burst gave 403 and 500 answers and no 429) | none |
| WebSocket authorizer | AWS::ApiGatewayV2::Authorizer | apiga-useast2-oecalc-ws-<env> | REQUEST, identity source `route.request.header.Authorization`, Lambda `fnc-useast2-oecalc-ws-authorizer-<env>` | only on `$connect`; the other routes are `NONE` (WebSocket APIs authorize only the connect); **[shared pool]** `IdentitySource: !If [AcceptQueryToken, !Ref AWS::NoValue, [route.request.header.Authorization]]`: omitted in dev only (API Gateway requires every listed source, so header plus query would refuse every client; checked after the dev deployment with `get-authorizers`: empty); prod keeps the header source and answers 401 without calling the Lambda | none |
| Routes, integration, route responses | AWS::ApiGatewayV2::Route, Integration, RouteResponse | `$connect`, `$disconnect`, `calculate`, `$default` | One AWS_PROXY integration to ws-handler; `calculate` and `$default` have a `$default` route response so the reply reaches the caller | | none |
| Invoke permissions | AWS::Lambda::Permission | (generated) | `apigateway.amazonaws.com` may invoke the authorizer and the handler, limited to this API | | none |
| WebSocket access log group | AWS::Logs::LogGroup | /aws/apigateway/apig-useast2-oecalc-ws-<env> | Stage access log destination, 90 days (prod; 14 in dev) | | ingestion |
| Events API | AWS::AppSync::Api | appse-useast2-oecalc-ws-ops-<env> | Auth providers Cognito (only tokens of this app client) and IAM; connect Cognito or IAM; default publish IAM; default subscribe Cognito; logs ERROR through the AppSync logs role | no WAF, no custom domain, no alarms; **[shared pool]** effective pool ID and `AppIdClientRegex` anchored `^<client id>$`  | per operation and connection minute |
| Events log group | AWS::Logs::LogGroup | /aws/appsync/apis/<events-api-id> | Events API logs, 90 days in prod, 14 in dev (explicit) | AWS path exempt | ingestion |
| Channel namespace | AWS::AppSync::ChannelNamespace | ops | Publish IAM, subscribe Cognito; the `onSubscribe` handler allows the group `ops` only; `onPublish` forwards unchanged | code is inline in the template, a copy of `appsync/events/ops_handlers.js` (CI checks both are identical) | none |
| WebSocket custom domain | AWS::ApiGatewayV2::DomainName | wss.<web domain> (the host is the name) | **[shared pool]** Regional custom domain of the WebSocket API; certificate ARN from the plain parameter `WsCertificateArn`, which the deploy workflow fills with the value shared-resources publishes in SSM after checking it with `acm describe-certificate` | condition `UseCustomDomain`, dev only; `REGIONAL`, `TLS_1_2` fixed; no DNS record, certificate or alarm here; the host name is create-only (a change replaces the domain) | no fixed fee expected |
| WebSocket API mapping | AWS::ApiGatewayV2::ApiMapping | (no name) | **[shared pool]** Maps the WebSocket stage at the root of `wss.<web domain>` (URL without stage segment) | condition `UseCustomDomain`, dev only | none |
| Published DNS target | AWS::SSM::Parameter (String, Standard) x2 | `/oecalc/<env>/api-backends/ws/dns-name` and `/oecalc/<env>/api-backends/ws/hosted-zone-id` (the names the shared-resources `ws` spec reads) | **[shared pool]** Regional domain name and hosted zone ID read by shared-resources for the alias record | condition `UseCustomDomain`, dev only; deleting this stack removes them while shared-resources keeps its alias record, so that record goes first | free (Standard) |

## Outputs

`Region`, `UserPoolId`, `UserPoolClientId`, `GraphQlUrl`, `GraphQlRealtimeUrl` (unused), `TableCalculations`, `WebSocketUrl` (user sessions, read by `calc session`), `WebSocketCustomUrl` (dev only, only with the custom domain), `EventsHttpDomain` (Events publish endpoint, IAM only) and `EventsRealtimeDomain` (read by `calc-ops watch`). `calc configure --stack` stores the three new ones when present. In shared mode `UserPoolId` and `UserPoolClientId` are the shared pool and the webpage client.

## Delta 2026-12-23: Terraform + Terragrunt units for dev

Update 2026-12-23: the Terraform code of this design is written and merged; `dev` still runs on CloudFormation. The design adds a second deploy path for `dev`, selected with `IAC_TOOL=terraform`; `prod` stays on
CloudFormation. Every value comes from `aws/cloudformation/templates/nested/*.yaml` and `parameters/dev-us-east-2.json`, not from the
inventory table above, which describes an earlier template. The decision is in
[ADR 0016](adr/0016-terraform-second-deploy-path-for-dev.md). Both paths use the same names, so they never exist
together in `dev`.

Six Terragrunt units call components of this repository (`aws/terraform/components/<unit>`). The components call blocks of the shared
Terraform modules repository, pinned by exact tag and recorded commit. State: the account state bucket (name read from SSM), key prefix
`over-engineered-simple-calculator-websocket-version/dev/<unit>/`, native lock file. The bucket, the artifacts bucket, the
permissions boundary, the deploy role, the API Gateway logs role, the certificate and the user pool are read, never created.

### Units (dev)

Names omit the prefix `<acronym>-useast2-oecalc-ws-` and the suffix `-dev`. Blocks receive `context = "oecalc"` and a descriptor that
starts with `ws`. "A" and "B" are the two block releases described in point 4; the other blocks fit as they are.

| Unit (apply order) | Resources | Block | Needs |
|---|---|---|---|
| security (1) | Key, alias `alias/kms-useast2-oecalc-ws-dev` | `kms-key` (A) | - |
| data (2) | Tables `calculations` (sort key, stream) and `idempotency` (expiry); queue `ops-publisher-dlq` | `dynamodb-table` x2 (A); `sqs-queue` | security |
| ops (3) | Events API `ops`, namespace `ops`, logs role `events-logs`, log group; topic `alerts` with the e-mail subscription | `appsync-events` (B); `sns-topic` | security |
| functions (4) | Layer `core`; functions `calculate`, `authorizer`, `handler`, `ops-publisher`, each with role and log group; stream mapping | `lambda-layer` (A); `lambda-function` x4 (A) | security, data, ops |
| api (5) | GraphQL API, two roles, two data sources, two resolvers, log group; WebSocket API with authorizer, four routes, stage, two log groups and custom domain; two SSM contract parameters | `appsync-graphql` (B); `websocket-api` (B); the parameters are single resources | security, data, ops, functions |
| alarms (6) | The six alarms, with `ALARM` and `OK` actions | `cloudwatch-alarm` | data, ops, functions |

Removal runs in reverse order. The five mandatory tags come from the provider `default_tags`.

### 1. Key policy

The block keeps its policy for today's callers. Optional inputs reproduce the policy of `security.yaml` statement by statement:

| Statement in `security.yaml` | How the block writes it |
|---|---|
| KeyAdministration | Already equal |
| WorkloadRolesUse | Usage statement, `via_services = [dynamodb, sqs, logs]`, limited by `usage_principal_arn_patterns` to the workload role names |
| DeployRoleGrants | Grant statement, `grant_via_services = [dynamodb]`, limited by `grant_principal_arn_patterns` to the deploy role |
| CloudWatchAlarmsToTopic | `service_producers = [cloudwatch.amazonaws.com]`, already equal |
| CloudWatchLogsService | `log_group_arn_patterns`: the same four patterns |
| DenyDirectGrants, DenyGrantsOutsideDynamoDb | `deny_direct_grants = true` |
| DeployRoleUse, DeployRoleDecrypt, OperatorLogRead, OperatorLogReadDescribe, ApiGatewayAccountLogsRole | `account_statements`: allow statements for principals of this account that always carry a condition |

The role names are patterns built from the naming parts, so the key does not depend on the roles. Terraform calls AWS as the deploy
role itself, which needs what it has today: `DescribeKey` through DynamoDB, Logs, SQS and SNS, `Decrypt` through DynamoDB, and
`CreateGrant` through DynamoDB for AWS resources. CloudWatch Logs documents `DescribeKey` as the caller permission to create an
encrypted group. No role or service gains access.

### 2. WebSocket deployment

- The stage uses an explicit deployment (`auto_deploy = false`): the provider documents automatic deployment for HTTP APIs only.
- The trigger is a hash of the **configured values** that shape the API: routes, integrations, authorizer (address and identity sources),
  route selection expression, the values that the block fixes for them, and `redeploy_token`. It never hashes whole resources: the
  provider warns that this forces a second deployment on the next run. Stage settings (throttling, logs) need no deployment. The
  deployment depends on every route, route response, integration and the authorizer, and the new one is created before the old one is
  deleted. Adding or changing a route needs one deployment.
- **Removing a route needs two deployments.** API Gateway serves a snapshot, and with "create before destroy" the new snapshot can be
  taken before the route is deleted. The hash would not change again, so the second deployment is asked for with `redeploy_token`:
  1. One change removes the route and adds a temporary entry to the plan check for its exact addresses (point 7). Deploy.
  2. The next change removes that entry and gives `redeploy_token` a new value. Deploy: the new snapshot cannot hold the route.
  3. A message for the removed route must now reach `$default`.

  The procedure is right whatever the order inside the first run.
- In `dev` the authorizer has no identity source (`identity_sources = []`), because the token may also arrive in the query string. With
  `AcceptQueryToken = false` it is `route.request.header.Sec-WebSocket-Protocol`.
- Changing that setting updates the authorizer in place in AWS (`IdentitySource`: no interruption), and the provider page does not mark
  the argument as forcing a new resource. If it did, the plan check would stop before any change. The `functions` unit applies before
  `api`, so the function decides first in both directions and a missing token is always refused.

### 3. Log groups named after a generated API id

AppSync: logs role without policy, API, log group `/aws/appsync/apis/<api id>`, role policy for that group only, then the namespace or
the resolvers. WebSocket: API, then `/aws/apigateway/<api id>/<stage>` and the access group, then the stage. So no service creates a
group without key and retention. The provider removes the final `:*` from the group address, so the blocks add it in the role policy
(`"${log_group.arn}:*"`), the form that `lambda-function` already uses.

### 4. Shape of the blocks

Common inputs of every block: `context`, `region_code`, `env_type`, and `descriptor` where the name needs it. Every new input of
release A is optional, and its default keeps the plan of today's callers.

**Release A (existing blocks)**

| Block | New inputs (type, default) | New outputs |
|---|---|---|
| `kms-key` | `usage_principal_arn_patterns` (list(string), null); `grant_principal_arn_patterns` (list(string), null); `log_group_arn_patterns` (list(string), []); `deny_direct_grants` (bool, false: denies grants not made for an AWS resource and grants outside `grant_via_services`); `account_statements` (list(object({sid, actions = list(string), condition = map(map(list(string)))})), []). Validation: condition never empty; unique sid; every action is exactly one of `kms:Encrypt`, `kms:Decrypt`, `kms:ReEncrypt*`, `kms:GenerateDataKey*`, `kms:DescribeKey` (an allow-list: any other text, also another wildcard, is refused) | none |
| `dynamodb-table` | `range_key` (string, null; must be in `attributes`); `stream_view_type` (string, null = no stream); `ttl_attribute` (string, null = no expiry) | `stream_arn` (null without stream) |
| `lambda-function` | `description` (string, null); `log_group_kms_key_arn` (string, null); `stream_source` (object({stream_arn, batch_size, maximum_retry_attempts, starting_position = "LATEST", maximum_batching_window_s = 0, bisect_on_error = true, filter_patterns = [], failure_queue_arn = null}), null). It reports partial batch failures; the caller passes the stream, queue and key permissions in `statements` | `invoke_arn`; `stream_mapping_id` (null without source) |
| `lambda-layer` | `skip_destroy` (bool, true) | none |

**Release B (new blocks)**

| Block | Inputs | Fixed by the block | Outputs |
|---|---|---|---|
| `websocket-api` | `description`; `route_selection_expression` (`$request.body.action`); `authorizer` (required: function_name, invoke_arn, identity_sources = `[route.request.header.Authorization]`; an empty list relaxes it); `integrations` (map: function_name, invoke_arn); `routes` (map by route key: integration, two_way = false; `$connect` required); `throttling` (rate_limit, burst_limit); `route_throttling` (map by route key, {}); `access_log_format` (default without address, headers or query string); `kms_key_arn`; `log_retention_days`; `custom_domain` (object({domain_name, certificate_arn}), null); `redeploy_token` (string, "": any new value forces a deployment) | Authorizer on `$connect`; stage named as `env_type`; explicit deployment; execution logs at ERROR without data trace; both log groups with the key; the authorizer function may be invoked only from `<execution arn>/authorizers/<authorizer id>`, the integration functions only from `<execution arn>/*`; regional domain, TLS 1.2, mapping without key | `api_id`, `api_name`, `execution_arn`, `stage_name`, `stage_url`, `domain_url`, `domain_target_name`, `domain_hosted_zone_id` (these three null without domain), `access_log_group_name`, `execution_log_group_name` |
| `appsync-events` | `cognito` (user_pool_id, allowed_client_ids); `namespaces` (map: code_handlers, publish_auth_modes = `[AWS_IAM]`, subscribe_auth_modes = `[AMAZON_COGNITO_USER_POOLS]`); `logs_role_descriptor` (null = `<descriptor>-logs`); `kms_key_arn`; `log_retention_days`; `permissions_boundary_name` | Providers and connection modes Cognito and IAM only, no API key; default publish IAM, default subscribe Cognito; anchored client expression built from the ids; logs at ERROR; logs role as described below | `api_id`, `api_arn`, `http_domain`, `realtime_domain` (read from the `dns` map without regard to upper or lower case; a missing key is an error), `namespace_arns` (map), `log_group_name` |
| `appsync-graphql` | `schema`; `cognito` (as above); `lambda_data_sources` (map: function_arn); `dynamodb_data_sources` (map: table_name); `data_source_statements` (same shape as `statements` of `lambda-function`); `resolvers` (map: type, field, data_source, code = null); `query_depth_limit`; `resolver_count_limit`; `tracing`; `introspection` (false); `logs_role_descriptor` (null = `<descriptor>-gql-logs`); `data_source_role_descriptor` (null = `<descriptor>-gql-ds`); `kms_key_arn`; `log_retention_days`; `permissions_boundary_name` | Cognito only, anchored client expression; logs at ERROR without verbose content; one role for the data sources and one for the logs, as described below | `api_id`, `api_arn`, `graphql_url`, `realtime_url`, `log_group_name` |

Fixed in both AppSync blocks:

- **Roles**: permissions boundary; trust only for `appsync.amazonaws.com` with `aws:SourceAccount` equal to this account. The logs role
  writes only to its own log group and has the statement `UseKeyThroughLogs` (`kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey*` on the
  key, only through CloudWatch Logs).
- **Identity guards**: `user_pool_id` must match `^[a-z]{2}-[a-z]+-[0-9]_[A-Za-z0-9]+$`; `allowed_client_ids` must hold at least one id, no
  repeated ones, each `^[a-z0-9]{20,128}$`. An empty or open expression is not possible.

**Values this repository must pass, because the block default is another one**

| Block | Value |
|---|---|
| `lambda-function` | `create_alias = false`, `alarms = {}` (the alarms unit has them), `trust_source_account = true`, `handler = "handler.lambda_handler"` |
| `dynamodb-table` | `throttle_alarms = false` |
| `kms-key` | `name_tag = true`, `grant_via_services = [dynamodb]` |
| `lambda-layer` | `skip_destroy = false` |
| `sns-topic` | `policy_id = "AlertsTopicPolicy"`, `allow_cloudwatch_alarms = true` |
| `appsync-events` | `logs_role_descriptor = "ws-events-logs"` |

**Guards of `root.yaml` carried by the components**: exactly two client ids and different from each other; support e-mail not empty and with the
same pattern (the topic block alone would create no subscription and no error); certificate and host both present or both absent. The
rules for `prod` are not carried, because this path refuses `prod`.

Each block also has the usual `effective_settings` output for tests. This repository keeps the schema, the resolver and handler code
(read from `aws/src`, never copied), the access log format, the policy statements, the alarms and the two contract parameters.

### 5. Packages

`aws/scripts/tf_package.py` (new, under 150 lines) runs the same `sam build` and layer build as the CloudFormation path (arm64, Python
3.14) and writes five zips: sorted entries, fixed date and permissions, no `__pycache__`, stored without compression so that the
result does not depend on the compression library of the runner. The build runs before AWS credentials exist and before every plan,
also in `review-only`. The `functions` unit reads the files from the folder in `TG_PACKAGES_DIR`: the hexadecimal SHA-256 names the object
(`over-engineered-simple-calculator-websocket-version/dev/<package>/<sha256>.zip` in the artifacts bucket) and the base64 one is the hash
in the plan. The pipeline uploads the zips after the plan check and before the apply. The same commit gives the same hashes and an
empty plan.

### 6. Outputs for the command line and the end-to-end scripts

The `api` unit has one output for clients, `client_config`: a map with the eight names of the root stack outputs (`Region`, `UserPoolId`,
`UserPoolClientId`, `GraphQlUrl`, `WebSocketUrl`, `WebSocketCustomUrl`, `EventsHttpDomain`, `EventsRealtimeDomain`), marked sensitive.
`terragrunt output -json client_config` writes it to a private file outside the repository (`~/.calc/outputs-dev.json`, mode 600).
`calc configure` and the end-to-end scripts accept `--outputs-file` instead of `--stack` and apply the same checks; a missing value is
named. The pipeline smoke test reads the same map. No AWS resource is added.

### 7. Ownership check and allowed replacements

| Run in dev | Checked before any write | Result |
|---|---|---|
| Deploy, Terraform, `deploy` | The root stack exists in any state except deleted | Stop: CloudFormation owns dev |
| Deploy, Terraform, `review-only` | Same | Notice, then plan |
| Deploy, CloudFormation, any mode | The root stack does not exist, but a name of `mustNotExist.dev` (`stacks.json`) does | Stop: Terraform owns dev, or something was left behind |
| Destroy, Terraform | The root stack exists | Stop: CloudFormation owns dev |
| Destroy, CloudFormation | The root stack does not exist, but a name of that list does | Stop: Terraform owns dev, or something was left behind |

The name search is the one the leftover check already uses. It does not read the state, and it sees an incomplete Terraform creation,
because the key alias is created first. Deploy and destroy share one concurrency group, so they do not overlap.

The plan check stops every delete, replace and forget. Two addresses may be **replaced** (a delete alone still stops):

- unit `functions`: `module.core_layer.aws_lambda_layer_version.this`
- unit `api`: `module.websocket_api.aws_apigatewayv2_deployment.this`

Any other delete or replacement needs a **temporary entry**: exact unit, address and action in the versioned allow-list of the check,
approved by the owner and removed in the next change, as the change-set guard of CloudFormation already works. Tables, key and APIs
never get one.

**After a failed apply**

- A new run continues where the last one stopped, if the cause is fixed and no resource was left marked as damaged (tainted).
- A tainted resource is a replacement, so the check stops. It needs a temporary entry or, for a table, the key or an API, removing dev.
- Removing a half-created dev: units never applied have no outputs, so every `dependency` has mock outputs. They are allowed in
  `review-only` (plan only) and in a destroy (plan and apply), never in a deploy. They are merged with
  the real outputs (`mock_outputs_merge_strategy_with_state = "shallow"`), because a half-applied unit has only some of them, and their
  values must pass the validations of the blocks. A unit with nothing to delete is not applied. The
  package hashes use a fixed placeholder in a destroy, because nothing is built there; the identity values are still required.
- A resource that was created but never reached the state is not removed by Terraform. The leftover check names it and the owner deletes
  it by hand before the next creation.

### 8. Accepted differences with CloudFormation

| # | Cause | Difference | Noticeable by |
|---|---|---|---|
| 1 | Tool | Units, state and `dependency` values instead of stacks, outputs and `aws:cloudformation:*` tags; the functions also lose the tag `lambda:createdBy` that SAM adds; the check of the saved plan replaces the change-set guard | Operator: no stack in the console, values come from `terragrunt output` |
| 2 | Tool | No automatic rollback: a failed apply leaves dev half changed until a new run, a temporary entry or its removal solves it (point 7) | Operator |
| 3 | Tool | The state holds the alert e-mail and the Cognito ids; no secret (CloudFormation hides the e-mail parameter) | Operator |
| 4 | Provider | Explicit WebSocket deployment: a change made by hand is not served until the next deployment, and removing a route needs two | Operator |
| 5 | Provider | Values that CloudFormation leaves out are written: integration method `POST` and pass-through `WHEN_NO_MATCH`; point-in-time recovery `false` on `idempotency` | Nobody |
| 6 | Packages | Zips named by their hash, not by SAM. The old layer version is deleted before the new one is published; the functions keep working | Nobody |
| 7 | Blocks | Texts only: statement ids of the key and function policies, descriptions of roles, ids of the invoke permissions | Nobody |

The application behaves the same: a caller of GraphQL, WebSocket or Events sees none of them. New API ids and a new e-mail confirmation
come from creating the environment again, not from the tool.

