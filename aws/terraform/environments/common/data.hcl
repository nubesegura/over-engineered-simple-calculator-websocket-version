# Calculations and idempotency tables and the dead-letter queue of the operations publisher.
locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))

  # Mocks in a plan only when the caller asks (review-only, destroy, local previews): a deploy never plans with them.
  # A destroy (TG_DESTROY) also applies its saved plan with them: a failed apply can leave a dependency half written.
  mock_apply    = get_env("TG_DESTROY", "false") == "true" ? ["apply"] : []
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? concat(["init", "validate", "plan", "show"], local.mock_apply) : ["init", "validate"]
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/data"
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
  kms_key_arn                  = dependency.security.outputs.kms_key_arn
  table_point_in_time_recovery = local.env_vars.locals.table_point_in_time_recovery
  table_deletion_protection    = local.env_vars.locals.table_deletion_protection
  table_contributor_insights   = local.env_vars.locals.table_contributor_insights
}
