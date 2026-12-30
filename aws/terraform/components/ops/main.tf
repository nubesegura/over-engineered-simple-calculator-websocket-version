# Events API with the ops namespace and the alerts topic. Values equal aws/cloudformation/templates/nested/ops.yaml.
# The queue alarm is in the alarms unit.
locals {
  workload = "ws"
}

module "alerts" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/sns-topic?ref=v1.0.0"

  context                 = var.context
  region_code             = var.region_code
  env_type                = var.env_type
  descriptor              = "${local.workload}-alerts"
  kms_key_id              = var.kms_key_arn
  policy_id               = "AlertsTopicPolicy"
  allow_cloudwatch_alarms = true
  email_endpoint          = var.support_email
}

# The block writes the authorization modes, the logs role and the log group named after the API.
module "events" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/appsync-events?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${local.workload}-ops"
  cognito = {
    user_pool_id       = var.cognito_user_pool_id
    allowed_client_ids = [var.cognito_app_client_id, var.cognito_public_app_client_id]
  }
  namespaces                = { ops = { code_handlers = var.ops_handlers_code } }
  logs_role_descriptor      = "${local.workload}-events-logs"
  kms_key_arn               = var.kms_key_arn
  log_retention_days        = var.log_retention_days
  permissions_boundary_name = var.permissions_boundary_name
}
