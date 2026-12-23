# Events API of the operations channels and the alerts topic with its e-mail subscription.
locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))
  email    = local.env_vars.locals.support_email

  # Commands that never check the variable accept a placeholder; plan, apply and destroy stop without the real value.
  offline = contains(["init", "validate", "output", "show", "render", "state"], get_terraform_command())

  mock_apply    = get_env("TG_DESTROY", "false") == "true" ? ["apply"] : []
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? concat(["init", "validate", "plan", "show"], local.mock_apply) : ["init", "validate"]

  identity = {
    for name, value in {
      COGNITO_USER_POOL_ID         = local.env_vars.locals.cognito_user_pool_id
      COGNITO_APP_CLIENT_ID        = local.env_vars.locals.cognito_app_client_id
      COGNITO_PUBLIC_APP_CLIENT_ID = local.env_vars.locals.cognito_public_app_client_id
    } : name => value != "" ? value : local.offline ? "placeholder" : tonumber("set ${name} before plan, apply or destroy")
  }
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/ops"
}

dependency "security" {
  config_path = "../security"
  mock_outputs = {
    kms_key_arn = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

inputs = {
  kms_key_arn   = dependency.security.outputs.kms_key_arn
  support_email = local.email != "" ? local.email : local.offline ? "alerts@example.invalid" : tonumber("set SUPPORT_EMAIL before plan, apply or destroy")

  cognito_user_pool_id         = local.identity.COGNITO_USER_POOL_ID
  cognito_app_client_id        = local.identity.COGNITO_APP_CLIENT_ID
  cognito_public_app_client_id = local.identity.COGNITO_PUBLIC_APP_CLIENT_ID

  permissions_boundary_name = local.env_vars.locals.permissions_boundary_name
  log_retention_days        = local.env_vars.locals.log_retention_days
  ops_handlers_code         = file("${get_repo_root()}/aws/src/appsync/events/ops_handlers.js")
}
