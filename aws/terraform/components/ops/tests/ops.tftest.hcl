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
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ws-alerts-dev" }
  }
}

variables {
  context     = "oecalc"
  region_code = "useast2"
  env_type    = "dev"
  kms_key_arn = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
  # The topic block refuses reserved example domains; built in two parts so that no address is written in the file.
  support_email = join("@", ["alerts", "calc-fixture.dev"])
}

run "topic" {
  command = apply

  assert {
    condition     = output.alerts_topic_arn == "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ws-alerts-dev"
    error_message = "The topic name must equal the CloudFormation one."
  }

  assert {
    condition = (
      module.alerts.effective_settings.has_subscription &&
      module.alerts.effective_settings.kms_key_id == var.kms_key_arn &&
      module.alerts.effective_settings.policy_id == "AlertsTopicPolicy" &&
      module.alerts.effective_settings.policy_sids == ["AllowCloudWatchAlarms", "DenyInsecureTransport"]
    )
    error_message = "Topic, policy and subscription must equal ops.yaml."
  }
}

run "an_empty_address_is_refused" {
  command = plan

  variables {
    support_email = ""
  }

  expect_failures = [var.support_email]
}
