# Customer managed key of the environment (tables, queue, topic and every log group) and its alias. The policy equals
# aws/cloudformation/templates/nested/security.yaml statement by statement (docs/architecture.md, delta point 1).
data "aws_partition" "current" {}

data "aws_region" "current" {}

data "aws_caller_identity" "current" {}

locals {
  workload   = "ws"
  dns_suffix = data.aws_partition.current.dns_suffix
  iam_prefix = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role"

  # Patterns built from the naming parts, so the key does not depend on the roles.
  workload_role_pattern = "${local.iam_prefix}/iamr-${var.region_code}-${var.context}-${local.workload}-*-${var.env_type}"
  deploy_role_arn       = "${local.iam_prefix}/${var.deploy_role_name}"

  log_group_prefix = "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:log-group:"
  log_group_patterns = [
    "${local.log_group_prefix}/aws/lambda/fnc-${var.region_code}-${var.context}-${local.workload}-*-${var.env_type}",
    "${local.log_group_prefix}/aws/apigateway/apig-${var.region_code}-${var.context}-${local.workload}-${var.env_type}",
    "${local.log_group_prefix}/aws/apigateway/*/${var.env_type}",
    "${local.log_group_prefix}/aws/appsync/apis/*",
  ]

  via = { for service in ["dynamodb", "logs", "sns", "sqs"] : service => "${service}.${data.aws_region.current.region}.${local.dns_suffix}" }

  # kms:DescribeKey, kms:Decrypt (DynamoDB only) and reads of the encrypted logs, then the API Gateway logs role.
  account_statements = concat(
    [
      {
        sid     = "DeployRoleUse"
        actions = ["kms:DescribeKey"]
        condition = {
          ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn] }
          StringEquals = { "kms:ViaService" = [local.via.dynamodb, local.via.logs, local.via.sqs, local.via.sns] }
        }
      },
      {
        sid     = "DeployRoleDecrypt"
        actions = ["kms:Decrypt"]
        condition = {
          ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn] }
          StringEquals = { "kms:ViaService" = [local.via.dynamodb] }
        }
      },
      {
        sid     = "OperatorLogRead"
        actions = ["kms:Decrypt"]
        condition = {
          StringEquals = { "kms:ViaService" = [local.via.logs] }
          ArnLike      = { "kms:EncryptionContext:aws:logs:arn" = local.log_group_patterns }
        }
      },
      {
        sid       = "OperatorLogReadDescribe"
        actions   = ["kms:DescribeKey"]
        condition = { StringEquals = { "kms:ViaService" = [local.via.logs] } }
      },
    ],
    [for arn in [var.api_gateway_logs_role_arn] : {
      sid     = "ApiGatewayAccountLogsRole"
      actions = ["kms:Encrypt", "kms:GenerateDataKey*", "kms:Decrypt", "kms:DescribeKey"]
      condition = {
        ArnEquals    = { "aws:PrincipalArn" = [arn] }
        StringEquals = { "kms:ViaService" = [local.via.logs] }
      }
    } if arn != ""],
  )
}

module "key" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/kms-key?ref=v1.0.0"

  context              = var.context
  region_code          = var.region_code
  env_type             = var.env_type
  alias_descriptor     = local.workload
  name_tag             = true
  description          = "Main key of ${var.context} ${local.workload} (${var.env_type})"
  deletion_window_days = var.kms_deletion_window_days

  via_services                 = ["dynamodb", "sqs", "logs"]
  usage_principal_arn_patterns = [local.workload_role_pattern]
  grant_via_services           = ["dynamodb"]
  grant_principal_arn_patterns = [local.deploy_role_arn]
  deny_direct_grants           = true
  service_producers            = ["cloudwatch.${local.dns_suffix}"]
  log_group_arn_patterns       = local.log_group_patterns
  account_statements           = local.account_statements
}
