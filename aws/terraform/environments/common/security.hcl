# Environment key and its alias.
locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/security"
}

inputs = {
  kms_deletion_window_days  = local.env_vars.locals.kms_deletion_window_days
  deploy_role_name          = local.env_vars.locals.deploy_role_name
  api_gateway_logs_role_arn = local.env_vars.locals.api_gateway_logs_role_arn
}
