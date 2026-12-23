# Layer, four functions with their roles and log groups, and the stream source of the operations publisher.
locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))

  # The caller reads these at run time:
  #   TG_ARTIFACT_BUCKET  name read from SSM /addons/org/sam-artifacts/bucket-name
  #   TG_PACKAGES_DIR     folder written by aws/scripts/tf_package.py
  bucket       = get_env("TG_ARTIFACT_BUCKET", "")
  packages_dir = get_env("TG_PACKAGES_DIR", "")

  # Commands that never use the values accept placeholders; plan and apply stop without the real ones.
  offline = contains(["init", "validate", "output", "show", "render", "state"], get_terraform_command())
  destroy = get_env("TG_DESTROY", "false") == "true"

  mock_apply    = local.destroy ? ["apply"] : []
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? concat(["init", "validate", "plan", "show"], local.mock_apply) : ["init", "validate"]

  # Object key and hash of each package. A destroy builds nothing and uses a fixed placeholder.
  prefix = "over-engineered-simple-calculator-websocket-version/${local.env_vars.locals.env}"
  packages = {
    for name in ["core", "calculate", "authorizer", "handler", "ops-publisher"] : name => (
      local.offline || local.destroy ? {
        key        = "${local.prefix}/${name}/placeholder.zip"
        sha256_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        } : local.packages_dir != "" ? {
        key        = "${local.prefix}/${name}/${filesha256("${local.packages_dir}/${name}.zip")}.zip"
        sha256_b64 = filebase64sha256("${local.packages_dir}/${name}.zip")
      } : tonumber("set TG_PACKAGES_DIR before plan or apply")
    )
  }

  identity = {
    for name, value in {
      COGNITO_USER_POOL_ID         = local.env_vars.locals.cognito_user_pool_id
      COGNITO_APP_CLIENT_ID        = local.env_vars.locals.cognito_app_client_id
      COGNITO_PUBLIC_APP_CLIENT_ID = local.env_vars.locals.cognito_public_app_client_id
    } : name => value != "" ? value : local.offline ? "placeholder" : tonumber("set ${name} before plan, apply or destroy")
  }
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/functions"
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
    calculations_stream_arn = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-mock-calculations/stream/mock"
    idempotency_table_name  = "tb-mock-idempotency"
    idempotency_table_arn   = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-mock-idempotency"
    ops_publisher_dlq_arn   = "arn:aws:sqs:us-east-2:111122223333:sqs-mock"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

# events_http_domain and ops_namespace_arn come with the Events API of the ops unit; until then a deploy of this unit
# stops on them.
dependency "ops" {
  config_path = "../ops"
  mock_outputs = {
    alerts_topic_arn   = "arn:aws:sns:us-east-2:111122223333:sns-mock"
    events_http_domain = "mock.appsync-api.us-east-2.amazonaws.com"
    ops_namespace_arn  = "arn:aws:appsync:us-east-2:111122223333:apis/mock/channelNamespace/ops"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

inputs = {
  kms_key_arn               = dependency.security.outputs.kms_key_arn
  calculations_table_name   = dependency.data.outputs.calculations_table_name
  calculations_table_arn    = dependency.data.outputs.calculations_table_arn
  calculations_stream_arn   = dependency.data.outputs.calculations_stream_arn
  idempotency_table_name    = dependency.data.outputs.idempotency_table_name
  idempotency_table_arn     = dependency.data.outputs.idempotency_table_arn
  ops_publisher_dlq_arn     = dependency.data.outputs.ops_publisher_dlq_arn
  alerts_topic_arn          = dependency.ops.outputs.alerts_topic_arn
  events_http_domain        = dependency.ops.outputs.events_http_domain
  ops_namespace_arn         = dependency.ops.outputs.ops_namespace_arn
  permissions_boundary_name = local.env_vars.locals.permissions_boundary_name
  log_retention_days        = local.env_vars.locals.log_retention_days
  enable_xray               = local.env_vars.locals.enable_xray
  accept_query_token        = local.env_vars.locals.accept_query_token

  cognito_user_pool_id         = local.identity.COGNITO_USER_POOL_ID
  cognito_app_client_id        = local.identity.COGNITO_APP_CLIENT_ID
  cognito_public_app_client_id = local.identity.COGNITO_PUBLIC_APP_CLIENT_ID

  artifacts_bucket_name = local.bucket != "" ? local.bucket : local.offline ? "placeholder-artifacts" : tonumber("set TG_ARTIFACT_BUCKET before plan or apply")
  packages              = local.packages
}
