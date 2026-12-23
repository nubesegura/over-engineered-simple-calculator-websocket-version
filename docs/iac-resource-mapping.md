# IaC resource mapping - Terraform and CloudFormation

The AWS infrastructure of this repository is written twice: CloudFormation with the SAM transform (`aws/cloudformation/`)
and Terraform with Terragrunt (`aws/terraform/`). This page maps each resource of one tool to the matching piece of the
other, so a change in one can be carried to the other.

`dev` runs on CloudFormation today and `prod` stays on CloudFormation. Terraform is a second deploy path for `dev` only,
selected with `IAC_TOOL=terraform` ([ADR 0016](adr/0016-terraform-second-deploy-path-for-dev.md)).

## Units and stacks

The root stack is `aws/cloudformation/templates/root.yaml`; nested templates are in `templates/nested/`.

| Terragrunt unit (`aws/terraform/environments/dev/`) | Terraform component (`aws/terraform/components/`) | CloudFormation nested template (logical id) |
|---|---|---|
| `security` | `security` | `security.yaml` (`SecurityStack`) |
| `data` | `data` | `data.yaml` (`DataStack`) |
| `ops` | `ops` | `ops.yaml` (`OpsStack`) |
| `functions` | `functions` | `api.yaml` (`ApiStack`), layer and function part |
| `api` | `api` | `api.yaml` (`ApiStack`), GraphQL and WebSocket part |
| `alarms` | `alarms` | Alarms of `api.yaml` (`ApiStack`) and the queue alarm of `ops.yaml` (`OpsStack`) |
| `environments/root.hcl` and the `dependency` blocks | - | `root.yaml` (four `AWS::CloudFormation::Stack`, wired through `Outputs` and `Parameters`) |

## Blocks

Components call blocks of the shared repository `nubesegura-terraform-modules`, each at an exact tag. The tags and their
commits are recorded in `aws/terraform/block-pins.txt`.

| Block | Tag | Module names here (component) | CloudFormation resources it replaces |
|---|---|---|---|
| `kms-key` | `v0.7.0` | `key` (security) | KMS key and alias |
| `dynamodb-table` | `v0.7.0` | `calculations_table`, `idempotency_table` (data) | DynamoDB tables |
| `sqs-queue` | `v0.7.0` | `ops_publisher_dlq` (data) | SQS queue and queue policy |
| `sns-topic` | `v0.7.0` | `alerts` (ops) | SNS topic, topic policy and e-mail subscription |
| `appsync-events` | `v0.8.0` | `events` (ops) | Events API, channel namespace, its logs role, role policy and log group |
| `lambda-layer` | `v0.7.0` | `core_layer` (functions) | SAM layer |
| `lambda-function` | `v0.7.0` | `calculate`, `authorizer`, `handler`, `ops_publisher` (functions) | SAM function, role, log group, stream mapping |
| `appsync-graphql` | `v0.8.0` | `graphql` (api) | GraphQL API, schema, data sources, resolvers, roles and log group |
| `websocket-api` | `v0.8.0` | `websocket_api` (api) | WebSocket API, routes, stage, log groups, invoke permissions, custom domain |
| `cloudwatch-alarm` | `v0.8.0` | `alarms` (alarms) | CloudWatch alarms |

## Resource types

How to read the **Kind** column:

- **1:1** - one resource in each tool.
- **Property** - a separate resource in Terraform, a property of another resource in CloudFormation (or the reverse).
- **SAM** - CloudFormation creates it from a SAM resource (`AWS::Serverless::*`).
- **Reference** - not a managed resource: a lookup.
- **Terraform only** / **CloudFormation only** - no counterpart in the other tool.

### Security

| Terraform address | Block | CloudFormation (`security.yaml`) | Kind |
|---|---|---|---|
| `module.key` -> `aws_kms_key.this` | `kms-key` | `MainKmsKey` `AWS::KMS::Key` | 1:1 |
| `module.key` -> `aws_kms_alias.this` | `kms-key` | `MainKmsKeyAlias` `AWS::KMS::Alias` | 1:1 |

The key policy is built by the block from the inputs of the component; statement ids differ from the template.

### Data

| Terraform address | Block | CloudFormation (`data.yaml`) | Kind |
|---|---|---|---|
| `module.calculations_table` -> `aws_dynamodb_table.this` | `dynamodb-table` | `CalculationsTable` `AWS::DynamoDB::Table` | 1:1 |
| `module.idempotency_table` -> `aws_dynamodb_table.this` | `dynamodb-table` | `IdempotencyTable` `AWS::DynamoDB::Table` | 1:1 |
| `module.calculations_table` -> `aws_dynamodb_contributor_insights.table` | `dynamodb-table` | `ContributorInsightsSpecification` of `CalculationsTable` | Property |
| `module.ops_publisher_dlq` -> `aws_sqs_queue.this` | `sqs-queue` | `OpsPublisherDlq` `AWS::SQS::Queue` | 1:1 |
| `module.ops_publisher_dlq` -> `aws_sqs_queue_policy.this` | `sqs-queue` | `OpsPublisherDlqPolicy` `AWS::SQS::QueuePolicy` | 1:1 |

### Ops

| Terraform address | Block | CloudFormation (`ops.yaml`) | Kind |
|---|---|---|---|
| `module.alerts` -> `aws_sns_topic.this` | `sns-topic` | `AlertsTopic` `AWS::SNS::Topic` | 1:1 |
| `module.alerts` -> `aws_sns_topic_policy.this` | `sns-topic` | `AlertsTopicPolicy` `AWS::SNS::TopicPolicy` | 1:1 |
| `module.alerts` -> `aws_sns_topic_subscription.email` | `sns-topic` | `AlertsEmailSubscription` `AWS::SNS::Subscription` | 1:1 |
| `module.events` -> `aws_appsync_api.this` | `appsync-events` | `EventsApi` `AWS::AppSync::Api` | 1:1 |
| `module.events` -> `aws_appsync_channel_namespace.this` | `appsync-events` | `OpsNamespace` `AWS::AppSync::ChannelNamespace` | 1:1 |
| `module.events` -> `aws_iam_role.logs` | `appsync-events` | `EventsLogsRole` `AWS::IAM::Role` | 1:1 |
| `module.events` -> `aws_iam_role_policy.logs` | `appsync-events` | `EventsLogsRolePolicy` `AWS::IAM::RolePolicy` | 1:1 |
| `module.events` -> `aws_cloudwatch_log_group.this` | `appsync-events` | `EventsLogGroup` `AWS::Logs::LogGroup` | 1:1 |

### Functions

| Terraform address | Block | CloudFormation (`api.yaml`) | Kind |
|---|---|---|---|
| `module.core_layer` -> `aws_lambda_layer_version.this` | `lambda-layer` | `CoreLayer` `AWS::Serverless::LayerVersion` | SAM |
| `module.<function>` -> `aws_lambda_function.this` | `lambda-function` | `CalculateFunction`, `WsAuthorizerFunction`, `WsHandlerFunction`, `OpsPublisherFunction` (`AWS::Serverless::Function`) | SAM |
| `module.<function>` -> `aws_iam_role.this` | `lambda-function` | `CalculateRole`, `WsAuthorizerRole`, `WsHandlerRole`, `OpsPublisherRole` (`AWS::IAM::Role`) | 1:1 |
| `module.<function>` -> `aws_iam_role_policy.this` | `lambda-function` | `Policies` of each of those roles | Property |
| `module.<function>` -> `aws_cloudwatch_log_group.this` | `lambda-function` | `CalculateLogGroup`, `WsAuthorizerLogGroup`, `WsHandlerLogGroup`, `OpsPublisherLogGroup` (`AWS::Logs::LogGroup`) | 1:1 |
| `module.ops_publisher` -> `aws_lambda_event_source_mapping.stream` | `lambda-function` | `Events.CalculationsStream` (type `DynamoDB`) of `OpsPublisherFunction` | SAM |

`<function>` is `calculate`, `authorizer`, `handler` or `ops_publisher`. The template sets shared function settings in `Globals`;
the component passes them to each module. Neither tool publishes versions or aliases for these functions.

### API: GraphQL

| Terraform address | Block | CloudFormation (`api.yaml`) | Kind |
|---|---|---|---|
| `module.graphql` -> `aws_appsync_graphql_api.this` | `appsync-graphql` | `GraphQlApi` `AWS::AppSync::GraphQLApi` | 1:1 |
| `schema` of `aws_appsync_graphql_api.this` | `appsync-graphql` | `GraphQlSchema` `AWS::AppSync::GraphQLSchema` | Property |
| `module.graphql` -> `aws_appsync_datasource.dynamodb` | `appsync-graphql` | `CalculationsDataSource` `AWS::AppSync::DataSource` | 1:1 |
| `module.graphql` -> `aws_appsync_datasource.lambda` | `appsync-graphql` | `CalculateDataSource` `AWS::AppSync::DataSource` | 1:1 |
| `module.graphql` -> `aws_appsync_resolver.this` | `appsync-graphql` | `HistoryResolver`, `CalculateResolver` (`AWS::AppSync::Resolver`) | 1:1 |
| `module.graphql` -> `aws_iam_role.logs` | `appsync-graphql` | `GraphQlLogsRole` `AWS::IAM::Role` | 1:1 |
| `module.graphql` -> `aws_iam_role_policy.logs` | `appsync-graphql` | `GraphQlLogsRolePolicy` `AWS::IAM::RolePolicy` | 1:1 |
| `module.graphql` -> `aws_iam_role.data_source` | `appsync-graphql` | `GraphQlDataSourceRole` `AWS::IAM::Role` | 1:1 |
| `module.graphql` -> `aws_iam_role_policy.data_source` | `appsync-graphql` | `Policies` of `GraphQlDataSourceRole` | Property |
| `module.graphql` -> `aws_cloudwatch_log_group.this` | `appsync-graphql` | `GraphQlLogGroup` `AWS::Logs::LogGroup` | 1:1 |

### API: WebSocket

| Terraform address | Block | CloudFormation (`api.yaml`) | Kind |
|---|---|---|---|
| `module.websocket_api` -> `aws_apigatewayv2_api.this` | `websocket-api` | `WebSocketApi` `AWS::ApiGatewayV2::Api` | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_authorizer.this` | `websocket-api` | `WsAuthorizer` `AWS::ApiGatewayV2::Authorizer` | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_integration.this` | `websocket-api` | `WsHandlerIntegration` `AWS::ApiGatewayV2::Integration` | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_route.this` | `websocket-api` | `ConnectRoute`, `DisconnectRoute`, `CalculateRoute`, `DefaultRoute` (`AWS::ApiGatewayV2::Route`) | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_route_response.this` | `websocket-api` | `CalculateRouteResponse`, `DefaultRouteResponse` (`AWS::ApiGatewayV2::RouteResponse`) | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_deployment.this` | `websocket-api` | None: `AutoDeploy: true` on the stage | Terraform only |
| `module.websocket_api` -> `aws_apigatewayv2_stage.this` | `websocket-api` | `WebSocketStage` `AWS::ApiGatewayV2::Stage` | 1:1 |
| `module.websocket_api` -> `aws_cloudwatch_log_group.access` | `websocket-api` | `WebSocketAccessLogGroup` `AWS::Logs::LogGroup` | 1:1 |
| `module.websocket_api` -> `aws_cloudwatch_log_group.execution` | `websocket-api` | `WebSocketExecutionLogGroup` `AWS::Logs::LogGroup` | 1:1 |
| `module.websocket_api` -> `aws_lambda_permission.authorizer` | `websocket-api` | `WsAuthorizerInvokePermission` `AWS::Lambda::Permission` | 1:1 |
| `module.websocket_api` -> `aws_lambda_permission.integration` | `websocket-api` | `WsHandlerInvokePermission` `AWS::Lambda::Permission` | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_domain_name.this` | `websocket-api` | `WsDomainNameResource` `AWS::ApiGatewayV2::DomainName` | 1:1 |
| `module.websocket_api` -> `aws_apigatewayv2_api_mapping.this` | `websocket-api` | `WsApiMapping` `AWS::ApiGatewayV2::ApiMapping` | 1:1 |
| `aws_ssm_parameter.ws_backend` | component | `WsDnsNameParameter`, `WsHostedZoneIdParameter` (`AWS::SSM::Parameter`) | 1:1 |

The custom domain, its mapping and the two parameters exist only when the custom domain is on.

### Alarms

| Terraform address | Block | CloudFormation (`AWS::CloudWatch::Alarm`) | Kind |
|---|---|---|---|
| `module.alarms` -> `aws_cloudwatch_metric_alarm.this` (errors) | `cloudwatch-alarm` | `CalculateErrorsAlarm`, `WsAuthorizerErrorsAlarm`, `WsHandlerErrorsAlarm`, `OpsPublisherErrorsAlarm` (`api.yaml`) | 1:1 |
| `module.alarms` -> `aws_cloudwatch_metric_alarm.this` (throttles) | `cloudwatch-alarm` | `ThrottlesAlarm` (`api.yaml`) | 1:1 |
| `module.alarms` -> `aws_cloudwatch_metric_alarm.this` (dead-letter queue) | `cloudwatch-alarm` | `OpsPublisherDlqAlarm` (`ops.yaml`) | 1:1 |

## Inputs and outputs

Terraform names are the snake_case form of the template names (`EnvironmentType` -> `env_type`, `KmsKeyArn` -> `kms_key_arn`).
Values are in `environments/dev/env.hcl` and `cloudformation/parameters/<env>-us-east-2.json`, or supplied at run time.
The names that differ in more than case:

| Terraform input or output | CloudFormation parameter or output |
|---|---|
| `env_type` | `EnvironmentType` |
| `region_code` (from `root.hcl`) | `StrippedRegion` |
| `local.workload` in each component | `Workload` |
| `api_gateway_logs_role_arn` | `ApiGatewayCloudWatchRoleArn` |
| `ws_throttling` (`rate_limit`, `burst_limit`) | `WsThrottlingRateLimit`, `WsThrottlingBurstLimit` |
| `ws_connect_throttling` (`rate_limit`, `burst_limit`) | `ConnectThrottlingRateLimit`, `ConnectThrottlingBurstLimit` |
| `ws_custom_domain` | `EnableWsCustomDomain` |
| Built by the blocks from the two app client ids | `AllowedClientIdRegex` |
| `alerts_topic_arn` | `AlarmTopicArn` of `ApiStack`, `AlertsTopicArn` output of `OpsStack` |
| `dlq_name` (alarms), `ops_publisher_dlq_name` (data output) | `OpsPublisherDlqName` |
| `function_names`, `function_arns`, `invoke_arns` (maps) | `!Ref` and `!GetAtt` of the functions inside `api.yaml` |
| `artifacts_bucket_name`, `packages` | `CodeUri` and `ContentUri`, resolved by packaging |
| `graphql_schema`, `history_resolver_code` | `DefinitionS3Location`, `CodeS3Location` |
| `ops_handlers_code` (read from `aws/src/appsync/events/`) | Inline `CodeHandlers` of `OpsNamespace` |
| `ws_redeploy_token`, output `deployment_trigger` | None (`AutoDeploy`) |
| Output `client_config` of `api` (same keys) | Outputs of `root.yaml` |
| Output `alarm_names` | None |

## Only in one tool

- `aws_apigatewayv2_deployment` (Terraform): the stage uses an explicit deployment; the template deploys automatically.
- Four `AWS::CloudFormation::Stack` resources (`SecurityStack`, `DataStack`, `OpsStack`, `ApiStack`): Terraform uses units.
- Lambda packages: `aws/scripts/tf_package.py` builds them and the pipeline uploads them; CloudFormation uses `sam package`.
- State: Terraform keeps it in S3 with a lock file; CloudFormation keeps it in the stack.
- Every template is also written in Terraform.

Declared by a block and not created here, because the input that turns them on is not set:

| Resource in the block | Block |
|---|---|
| `aws_dynamodb_contributor_insights.index` (no secondary indexes) | `dynamodb-table` |
| `aws_cloudwatch_metric_alarm.throttles` | `dynamodb-table` |
| `aws_cloudwatch_metric_alarm.not_empty` | `sqs-queue` |
| `aws_lambda_alias.live`, `aws_lambda_event_source_mapping.queue`, `aws_cloudwatch_metric_alarm.this` | `lambda-function` |

The user pool, the permissions boundary, the deploy role, the artifacts and state buckets and the certificate are created
outside this repository. Both tools use them by name or value and create none of them.

## Keeping both in step

- A new resource is added in both tools in the same change, and this page gets its row.
- A **Property** row means the change goes to a different place in each tool.
- A change in a block comes with a new tag: update the `ref` in the component and `block-pins.txt`.
