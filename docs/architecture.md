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



