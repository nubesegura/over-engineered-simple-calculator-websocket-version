# Tables and the dead-letter queue. Values equal aws/cloudformation/templates/nested/data.yaml. The queue alarm is in
# the alarms unit.
locals {
  workload = "ws"
}

module "calculations_table" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/dynamodb-table?ref=v1.0.0"

  context     = var.context
  region_code = var.region_code
  env_type    = var.env_type
  descriptor  = "${local.workload}-calculations"
  hash_key    = "userId"
  range_key   = "sk"
  attributes = [
    { name = "userId", type = "S" },
    { name = "sk", type = "S" },
  ]
  stream_view_type       = "NEW_IMAGE"
  kms_key_arn            = var.kms_key_arn
  point_in_time_recovery = var.table_point_in_time_recovery
  deletion_protection    = var.table_deletion_protection
  contributor_insights   = var.table_contributor_insights
  throttle_alarms        = false # the template has none
}

module "idempotency_table" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/dynamodb-table?ref=v1.0.0"

  context                = var.context
  region_code            = var.region_code
  env_type               = var.env_type
  descriptor             = "${local.workload}-idempotency"
  hash_key               = "id"
  attributes             = [{ name = "id", type = "S" }]
  ttl_attribute          = "expiration"
  kms_key_arn            = var.kms_key_arn
  point_in_time_recovery = false
  deletion_protection    = var.table_deletion_protection
  contributor_insights   = false
  throttle_alarms        = false
}

module "ops_publisher_dlq" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/sqs-queue?ref=v1.0.0"

  context           = var.context
  region_code       = var.region_code
  env_type          = var.env_type
  descriptor        = "${local.workload}-ops-publisher-dlq"
  kms_key_id        = var.kms_key_arn
  retention_seconds = 1209600
}
