# Offline: the AWS provider is mocked, nothing is created.
mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-2" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws", dns_suffix = "amazonaws.com" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
}

variables {
  context                   = "oecalc"
  region_code               = "useast2"
  env_type                  = "dev"
  kms_deletion_window_days  = 7
  deploy_role_name          = "iamr-useast2-baseline-githubdeploy-org"
  api_gateway_logs_role_arn = "arn:aws:iam::111122223333:role/iamr-useast2-baseline-apigwlogs-org"
}

run "key_and_policy_inputs" {
  command = apply

  assert {
    condition     = output.kms_key_alias_name == "alias/kms-useast2-oecalc-ws-dev"
    error_message = "The alias must equal the CloudFormation one."
  }

  assert {
    condition = (
      module.key.effective_settings.description == "Main key of oecalc ws (dev)" &&
      module.key.effective_settings.deletion_window_days == 7 &&
      module.key.effective_settings.rotation &&
      module.key.effective_settings.service_producers == tolist(["cloudwatch.amazonaws.com"])
    )
    error_message = "Key settings must equal security.yaml."
  }

  assert {
    condition     = local.workload_role_pattern == "arn:aws:iam::111122223333:role/iamr-useast2-oecalc-ws-*-dev"
    error_message = "Only the workload roles use the key through the services."
  }

  assert {
    condition = [for s in local.account_statements : s.sid] == [
      "DeployRoleUse", "DeployRoleDecrypt", "OperatorLogRead", "OperatorLogReadDescribe", "ApiGatewayAccountLogsRole",
    ]
    error_message = "The account statements of security.yaml must all be present."
  }
}

run "no_statement_without_the_logs_role" {
  command = plan

  variables {
    api_gateway_logs_role_arn = ""
  }

  assert {
    condition     = length(local.account_statements) == 4
    error_message = "Without the account logs role there is no statement for it."
  }
}
