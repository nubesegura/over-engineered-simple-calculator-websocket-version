# Alerts topic. Values equal aws/cloudformation/templates/nested/ops.yaml. The Events API of the same template is
# added with the block release that holds it; the queue alarm is in the alarms unit.
locals {
  workload = "ws"
}

module "alerts" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/sns-topic?ref=v0.7.0"

  context                 = var.context
  region_code             = var.region_code
  env_type                = var.env_type
  descriptor              = "${local.workload}-alerts"
  kms_key_id              = var.kms_key_arn
  policy_id               = "AlertsTopicPolicy"
  allow_cloudwatch_alarms = true
  email_endpoint          = var.support_email
}
