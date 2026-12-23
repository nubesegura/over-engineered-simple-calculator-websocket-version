# GraphQL and WebSocket APIs, the custom domain and the two contract parameters.
locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))

  # Commands that never use the values accept placeholders; plan and apply stop without the real ones.
  offline = contains(["init", "validate", "output", "show", "render", "state"], get_terraform_command())
  destroy = get_env("TG_DESTROY", "false") == "true"

  mock_apply    = local.destroy ? ["apply"] : []
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? concat(["init", "validate", "plan", "show"], local.mock_apply) : ["init", "validate"]

  # Certificate and host of the custom domain, read by the caller at run time. A destroy reads neither.
  custom_domain = local.env_vars.locals.ws_custom_domain
  certificate = !local.custom_domain ? "" : local.env_vars.locals.ws_certificate_arn != "" ? local.env_vars.locals.ws_certificate_arn : (
    local.offline || local.destroy ? "arn:aws:acm:us-east-2:111122223333:certificate/00000000-0000-0000-0000-000000000000" : tonumber("set TG_WS_CERTIFICATE_ARN before plan or apply")
  )
  domain_name = !local.custom_domain ? "" : local.env_vars.locals.ws_domain_name != "" ? local.env_vars.locals.ws_domain_name : (
    local.offline || local.destroy ? "wss.placeholder.invalid" : tonumber("set TG_WS_DOMAIN_NAME before plan or apply")
  )

  identity = {
    for name, value in {
      COGNITO_USER_POOL_ID         = local.env_vars.locals.cognito_user_pool_id
      COGNITO_APP_CLIENT_ID        = local.env_vars.locals.cognito_app_client_id
      COGNITO_PUBLIC_APP_CLIENT_ID = local.env_vars.locals.cognito_public_app_client_id
    } : name => value != "" ? value : local.offline ? "placeholder" : tonumber("set ${name} before plan, apply or destroy")
  }
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/api"
}

dependency "security" {
  config_path = "../security"
  mock_outputs = {
    kms_key_arn = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

dependency "data" {
  config_path = "../data"
  mock_outputs = {
    calculations_table_name = "tb-mock-calculations"
    calculations_table_arn  = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-mock-calculations"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

dependency "ops" {
  config_path = "../ops"
  mock_outputs = {
    events_http_domain     = "mock.appsync-api.us-east-2.amazonaws.com"
    events_realtime_domain = "mock.appsync-realtime-api.us-east-2.amazonaws.com"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

dependency "functions" {
  config_path = "../functions"
  mock_outputs = {
    function_names = { authorizer = "fnc-mock-authorizer", handler = "fnc-mock-handler" }
    function_arns  = { calculate = "arn:aws:lambda:us-east-2:111122223333:function:mock" }
    invoke_arns = {
      authorizer = "arn:aws:apigateway:us-east-2:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-2:111122223333:function:mock/invocations"
      handler    = "arn:aws:apigateway:us-east-2:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-2:111122223333:function:mock/invocations"
    }
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

inputs = {
  kms_key_arn             = dependency.security.outputs.kms_key_arn
  calculations_table_name = dependency.data.outputs.calculations_table_name
  calculations_table_arn  = dependency.data.outputs.calculations_table_arn
  events_http_domain      = dependency.ops.outputs.events_http_domain
  events_realtime_domain  = dependency.ops.outputs.events_realtime_domain
  calculate_function_arn  = dependency.functions.outputs.function_arns["calculate"]
  authorizer_function = {
    function_name = dependency.functions.outputs.function_names["authorizer"]
    invoke_arn    = dependency.functions.outputs.invoke_arns["authorizer"]
  }
  handler_function = {
    function_name = dependency.functions.outputs.function_names["handler"]
    invoke_arn    = dependency.functions.outputs.invoke_arns["handler"]
  }
  graphql_schema        = file("${get_repo_root()}/aws/src/graphql/schema.graphql")
  history_resolver_code = file("${get_repo_root()}/aws/src/graphql/resolvers/history.js")

  permissions_boundary_name = local.env_vars.locals.permissions_boundary_name
  log_retention_days        = local.env_vars.locals.log_retention_days
  enable_xray               = local.env_vars.locals.enable_xray
  accept_query_token        = local.env_vars.locals.accept_query_token
  ws_throttling             = local.env_vars.locals.ws_throttling
  ws_connect_throttling     = local.env_vars.locals.ws_connect_throttling
  ws_redeploy_token         = local.env_vars.locals.ws_redeploy_token
  ws_custom_domain          = local.custom_domain
  ws_certificate_arn        = local.certificate
  ws_domain_name            = local.domain_name

  cognito_user_pool_id         = local.identity.COGNITO_USER_POOL_ID
  cognito_app_client_id        = local.identity.COGNITO_APP_CLIENT_ID
  cognito_public_app_client_id = local.identity.COGNITO_PUBLIC_APP_CLIENT_ID
}
