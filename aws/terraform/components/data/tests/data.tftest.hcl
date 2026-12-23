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
  mock_resource "aws_dynamodb_table" {
    defaults = { stream_arn = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-mock/stream/2026-01-01T00:00:00.000" }
  }
}

variables {
  context                      = "oecalc"
  region_code                  = "useast2"
  env_type                     = "dev"
  kms_key_arn                  = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
  table_point_in_time_recovery = false
  table_deletion_protection    = false
  table_contributor_insights   = false
}

run "names_and_settings" {
  command = apply

  assert {
    condition = [output.calculations_table_name, output.idempotency_table_name, output.ops_publisher_dlq_name] == [
      "tb-useast2-oecalc-ws-calculations-dev", "tb-useast2-oecalc-ws-idempotency-dev",
      "sqs-useast2-oecalc-ws-ops-publisher-dlq-dev",
    ]
    error_message = "Names must equal the CloudFormation names."
  }

  assert {
    condition     = output.calculations_stream_arn != null && module.idempotency_table.stream_arn == null
    error_message = "Only the calculations table has a stream."
  }

  assert {
    condition = alltrue([for t in [module.calculations_table, module.idempotency_table] : (
      !t.effective_settings.pitr && !t.effective_settings.deletion_protection &&
      t.effective_settings.contributor_tables == 0 && length(t.effective_settings.alarm_names) == 0
    )])
    error_message = "Dev has no prod protections and the tables have no alarms."
  }

  assert {
    condition = (
      module.ops_publisher_dlq.effective_settings.retention_seconds == 1209600 &&
      module.ops_publisher_dlq.effective_settings.kms_key_id == var.kms_key_arn &&
      module.ops_publisher_dlq.effective_settings.policy_sids == ["DenyInsecureTransport"]
    )
    error_message = "Queue settings must equal data.yaml."
  }
}
