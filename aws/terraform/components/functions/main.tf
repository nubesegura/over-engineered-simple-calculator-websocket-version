# Layer, functions and the stream source. Values equal aws/cloudformation/templates/nested/api.yaml (Globals
# included). Log statements (own group) and trace statements come from the block; the alarms are in the alarms unit.
data "aws_region" "current" {}

data "aws_partition" "current" {}

locals {
  workload     = "ws"
  runtime      = "python3.14"
  architecture = "arm64"

  via = { for service in ["dynamodb", "logs", "sqs"] : service => "${service}.${data.aws_region.current.region}.${data.aws_partition.current.dns_suffix}" }

  artifacts = { for name, package in var.packages : name => merge(package, { bucket = var.artifacts_bucket_name }) }

  # The key is used only through the services that hold the data of each function.
  key_statement = {
    for name, statement in {
      tables_and_logs = { sid = "UseKeyThroughTablesAndLogs", services = ["dynamodb", "logs"] }
      logs            = { sid = "UseKeyThroughLogs", services = ["logs"] }
      stream_queue    = { sid = "UseKeyThroughStreamQueueAndLogs", services = ["dynamodb", "sqs", "logs"] }
      } : name => {
      sid       = statement.sid
      actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
      resources = [var.kms_key_arn]
      condition = { StringEquals = { "kms:ViaService" = [for s in statement.services : local.via[s]] } }
    }
  }

  table_statements = [
    { sid = "CalculationsWrite", actions = ["dynamodb:PutItem"], resources = [var.calculations_table_arn] },
    {
      sid       = "IdempotencyRecords"
      actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"]
      resources = [var.idempotency_table_arn]
    },
  ]
  publish_session_events = { sid = "PublishSessionEvents", actions = ["appsync:EventPublish"], resources = [var.ops_namespace_arn] }

  table_environment = {
    TABLE_CALCULATIONS = var.calculations_table_name
    TABLE_IDEMPOTENCY  = var.idempotency_table_name
    LOG_LEVEL          = "INFO"
  }

  authorizer_environment = merge(
    {
      USER_POOL_ID            = var.cognito_user_pool_id
      ALLOWED_CLIENT_IDS      = "${var.cognito_app_client_id},${var.cognito_public_app_client_id}"
      POWERTOOLS_SERVICE_NAME = "ws-authorizer"
      LOG_LEVEL               = "INFO"
    },
    var.accept_query_token ? { ACCEPT_QUERY_TOKEN = "true" } : {},
  )

  calculations_stream = {
    stream_arn             = var.calculations_stream_arn
    batch_size             = 10
    maximum_retry_attempts = 3
    filter_patterns        = ["{\"eventName\": [\"INSERT\"]}"]
    failure_queue_arn      = var.ops_publisher_dlq_arn
  }
}

module "core_layer" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/lambda-layer?ref=v1.0.0"

  context       = var.context
  region_code   = var.region_code
  env_type      = var.env_type
  descriptor    = "${local.workload}-core"
  description   = "Calculation domain and use cases shared by the functions"
  artifact      = local.artifacts["core"]
  runtimes      = [local.runtime]
  architectures = [local.architecture]
  skip_destroy  = false
}

module "calculate" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/lambda-function?ref=v1.0.0"

  context                   = var.context
  region_code               = var.region_code
  env_type                  = var.env_type
  service                   = "${local.workload}-calculate"
  description               = "Direct resolver of the calculate mutation"
  handler                   = "handler.lambda_handler"
  runtime                   = local.runtime
  architecture              = local.architecture
  memory_mb                 = 256
  timeout_s                 = 10
  tracing                   = var.enable_xray
  artifact                  = local.artifacts["calculate"]
  layers                    = [module.core_layer.layer_version_arn]
  environment               = merge(local.table_environment, { POWERTOOLS_SERVICE_NAME = "calculate" })
  statements                = concat(local.table_statements, [local.key_statement.tables_and_logs])
  log_retention_days        = var.log_retention_days
  log_group_kms_key_arn     = var.kms_key_arn
  permissions_boundary_name = var.permissions_boundary_name
  trust_source_account      = true
  create_alias              = false
  alarms                    = {}
  alarm_topic_arn           = var.alerts_topic_arn
}

module "authorizer" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/lambda-function?ref=v1.0.0"

  context                   = var.context
  region_code               = var.region_code
  env_type                  = var.env_type
  service                   = "${local.workload}-authorizer"
  description               = "Request authorizer of the WebSocket connect route"
  handler                   = "handler.lambda_handler"
  runtime                   = local.runtime
  architecture              = local.architecture
  memory_mb                 = 128
  timeout_s                 = 5
  tracing                   = var.enable_xray
  artifact                  = local.artifacts["authorizer"]
  layers                    = [module.core_layer.layer_version_arn]
  environment               = local.authorizer_environment
  statements                = [local.key_statement.logs]
  log_retention_days        = var.log_retention_days
  log_group_kms_key_arn     = var.kms_key_arn
  permissions_boundary_name = var.permissions_boundary_name
  trust_source_account      = true
  create_alias              = false
  alarms                    = {}
  alarm_topic_arn           = var.alerts_topic_arn
}

module "handler" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/lambda-function?ref=v1.0.0"

  context               = var.context
  region_code           = var.region_code
  env_type              = var.env_type
  service               = "${local.workload}-handler"
  description           = "Handler of the WebSocket routes"
  handler               = "handler.lambda_handler"
  runtime               = local.runtime
  architecture          = local.architecture
  memory_mb             = 256
  timeout_s             = 10
  tracing               = var.enable_xray
  artifact              = local.artifacts["handler"]
  layers                = [module.core_layer.layer_version_arn]
  log_retention_days    = var.log_retention_days
  log_group_kms_key_arn = var.kms_key_arn
  environment = merge(local.table_environment, {
    EVENTS_HTTP_DOMAIN      = var.events_http_domain
    POWERTOOLS_SERVICE_NAME = "ws-handler"
  })
  statements                = concat(local.table_statements, [local.publish_session_events, local.key_statement.tables_and_logs])
  permissions_boundary_name = var.permissions_boundary_name
  trust_source_account      = true
  create_alias              = false
  alarms                    = {}
  alarm_topic_arn           = var.alerts_topic_arn
}

module "ops_publisher" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/lambda-function?ref=v1.0.0"

  context               = var.context
  region_code           = var.region_code
  env_type              = var.env_type
  service               = "${local.workload}-ops-publisher"
  description           = "Publishes stored calculations to the operations channels"
  handler               = "handler.lambda_handler"
  runtime               = local.runtime
  architecture          = local.architecture
  memory_mb             = 256
  timeout_s             = 30
  tracing               = var.enable_xray
  artifact              = local.artifacts["ops-publisher"]
  layers                = [module.core_layer.layer_version_arn]
  log_retention_days    = var.log_retention_days
  log_group_kms_key_arn = var.kms_key_arn
  stream_source         = local.calculations_stream
  environment = merge(local.table_environment, {
    EVENTS_HTTP_DOMAIN      = var.events_http_domain
    POWERTOOLS_SERVICE_NAME = "ops-publisher"
  })
  statements = [
    {
      sid       = "ReadCalculationsStream"
      actions   = ["dynamodb:DescribeStream", "dynamodb:GetRecords", "dynamodb:GetShardIterator", "dynamodb:ListStreams"]
      resources = [var.calculations_stream_arn]
    },
    { sid = "PublishOperationEvents", actions = ["appsync:EventPublish"], resources = [var.ops_namespace_arn] },
    { sid = "SendFailedBatches", actions = ["sqs:SendMessage"], resources = [var.ops_publisher_dlq_arn] },
    local.key_statement.stream_queue,
  ]
  permissions_boundary_name = var.permissions_boundary_name
  trust_source_account      = true
  create_alias              = false
  alarms                    = {}
  alarm_topic_arn           = var.alerts_topic_arn
}
