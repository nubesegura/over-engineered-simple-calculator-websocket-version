# GraphQL and WebSocket APIs and the two contract parameters of the custom domain. Values equal
# aws/cloudformation/templates/nested/api.yaml; schema and resolver code are read from aws/src by the unit.
data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  workload     = "ws"
  dynamodb_via = "dynamodb.${data.aws_region.current.region}.${data.aws_partition.current.dns_suffix}"

  data_source_statements = [
    { sid = "HistoryQuery", actions = ["dynamodb:Query"], resources = [var.calculations_table_arn] },
    { sid = "InvokeCalculate", actions = ["lambda:InvokeFunction"], resources = [var.calculate_function_arn] },
    {
      sid       = "UseKeyThroughTables"
      actions   = ["kms:Decrypt"]
      resources = [var.kms_key_arn]
      condition = { StringEquals = { "kms:ViaService" = [local.dynamodb_via] } }
    },
  ]

  # No header, query string, address, token or full user id: the user is shown by the 8-character prefix only.
  access_log_format = "{\"requestId\":\"$context.requestId\",\"requestTimeEpoch\":\"$context.requestTimeEpoch\",\"connectionId\":\"$context.connectionId\",\"eventType\":\"$context.eventType\",\"routeKey\":\"$context.routeKey\",\"status\":\"$context.status\",\"integrationLatency\":\"$context.integrationLatency\",\"authorizeStatus\":\"$context.authorize.status\",\"subPrefix\":\"$context.authorizer.subPrefix\"}"

  # Name of the regional target that another repository reads to publish the DNS alias.
  backend_values = var.ws_custom_domain ? {
    dns-name = {
      description = "Regional target of the WebSocket custom domain"
      value       = module.websocket_api.domain_target_name
    }
    hosted-zone-id = {
      description = "Hosted zone of the regional target of the WebSocket custom domain"
      value       = module.websocket_api.domain_hosted_zone_id
    }
  } : {}
}

# Query limits and tracing of api.yaml (the block does not report them to the tests).
locals {
  graphql_settings = { query_depth_limit = 5, resolver_count_limit = 10, tracing = var.enable_xray }
}

module "graphql" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/appsync-graphql?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = local.workload
  cognito = {
    user_pool_id       = var.cognito_user_pool_id
    allowed_client_ids = [var.cognito_app_client_id, var.cognito_public_app_client_id]
  }
  schema = var.graphql_schema
  # Data source names cannot hold hyphens, so they do not follow the name pattern.
  dynamodb_data_sources  = { ds_calculations = { table_name = var.calculations_table_name } }
  lambda_data_sources    = { ds_calculate = { function_arn = var.calculate_function_arn } }
  data_source_statements = local.data_source_statements
  resolvers = {
    history   = { type = "Query", field = "history", data_source = "ds_calculations", code = var.history_resolver_code }
    calculate = { type = "Mutation", field = "calculate", data_source = "ds_calculate" }
  }
  query_depth_limit         = local.graphql_settings.query_depth_limit
  resolver_count_limit      = local.graphql_settings.resolver_count_limit
  tracing                   = local.graphql_settings.tracing
  kms_key_arn               = var.kms_key_arn
  log_retention_days        = var.log_retention_days
  permissions_boundary_name = var.permissions_boundary_name
}

# The block allows the authorizer function only from its authorizer and the handler only from this API.
module "websocket_api" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/websocket-api?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = local.workload
  description = "User sessions of the calculator over WebSocket"
  # With the query token (dev) there is no identity source: with several, all would have to be present.
  authorizer = merge(var.authorizer_function, {
    identity_sources = var.accept_query_token ? [] : ["route.request.header.Sec-WebSocket-Protocol"]
  })
  integrations = { handler = var.handler_function }
  routes = {
    "$connect"    = { integration = "handler" }
    "$disconnect" = { integration = "handler" }
    calculate     = { integration = "handler", two_way = true }
    "$default"    = { integration = "handler", two_way = true }
  }
  throttling         = var.ws_throttling
  route_throttling   = { "$connect" = var.ws_connect_throttling }
  access_log_format  = local.access_log_format
  kms_key_arn        = var.kms_key_arn
  log_retention_days = var.log_retention_days
  custom_domain      = var.ws_custom_domain ? { domain_name = var.ws_domain_name, certificate_arn = var.ws_certificate_arn } : null
  redeploy_token     = var.ws_redeploy_token
}

resource "aws_ssm_parameter" "ws_backend" {
  for_each = local.backend_values

  name        = "/${var.context}/${var.env_type}/api-backends/${local.workload}/${each.key}"
  description = each.value.description
  type        = "String"
  tier        = "Standard"
  value       = each.value.value
}
