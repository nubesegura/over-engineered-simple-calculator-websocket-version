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
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-2:111122223333:log-group:mock" }
  }
  mock_resource "aws_appsync_api" {
    defaults = { api_id = "eventsid", api_arn = "arn:aws:appsync:us-east-2:111122223333:apis/eventsid", dns = { HTTP = "h.appsync-api.example.com", REALTIME = "r.appsync-realtime-api.example.com" } }
  }
  mock_resource "aws_appsync_channel_namespace" {
    defaults = { channel_namespace_arn = "arn:aws:appsync:us-east-2:111122223333:apis/eventsid/channelNamespace/ops" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ws-alerts-dev" }
  }
}

variables {
  context     = "oecalc"
  region_code = "useast2"
  env_type    = "dev"

  permissions_boundary_name    = "iamp-useast2-baseline-boundary-org"
  log_retention_days           = 14
  ops_handlers_code            = "export function onPublish(ctx) { return ctx.events; }"
  cognito_user_pool_id         = "us-east-2_Mock12345"
  cognito_app_client_id        = "webclientwebclientweb000"
  cognito_public_app_client_id = "cliclientcliclientcli000"
  kms_key_arn                  = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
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

run "events_api" {
  command = apply

  assert {
    condition = (
      module.events.effective_settings.client_id_regex == "^(webclientwebclientweb000|cliclientcliclientcli000)$" &&
      module.events.effective_settings.log_retention_days == 14 &&
      jsonencode(module.events.effective_settings.namespaces) == jsonencode({
        ops = { publish = ["AWS_IAM"], subscribe = ["AMAZON_COGNITO_USER_POOLS"] }
      })
    )
    error_message = "The Events API accepts the two clients, publishes with IAM and subscribes with Cognito."
  }

  assert {
    condition = [output.events_http_domain, output.events_realtime_domain, output.ops_namespace_arn] == [
      "h.appsync-api.example.com", "r.appsync-realtime-api.example.com",
      "arn:aws:appsync:us-east-2:111122223333:apis/eventsid/channelNamespace/ops",
    ]
    error_message = "The unit publishes what functions and api read."
  }
}

run "an_empty_address_is_refused" {
  command = plan

  variables {
    support_email = ""
  }

  expect_failures = [var.support_email]
}
