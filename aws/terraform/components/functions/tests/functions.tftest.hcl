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
  mock_resource "aws_lambda_layer_version" {
    defaults = { arn = "arn:aws:lambda:us-east-2:111122223333:layer:lyr-useast2-oecalc-ws-core-dev:1" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-2:111122223333:function:mock" }
  }
}

variables {
  context                      = "oecalc"
  region_code                  = "useast2"
  env_type                     = "dev"
  kms_key_arn                  = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
  calculations_table_name      = "tb-useast2-oecalc-ws-calculations-dev"
  calculations_table_arn       = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-useast2-oecalc-ws-calculations-dev"
  calculations_stream_arn      = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-useast2-oecalc-ws-calculations-dev/stream/x"
  idempotency_table_name       = "tb-useast2-oecalc-ws-idempotency-dev"
  idempotency_table_arn        = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-useast2-oecalc-ws-idempotency-dev"
  ops_publisher_dlq_arn        = "arn:aws:sqs:us-east-2:111122223333:sqs-useast2-oecalc-ws-ops-publisher-dlq-dev"
  alerts_topic_arn             = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ws-alerts-dev"
  events_http_domain           = "events.appsync-api.us-east-2.amazonaws.com"
  ops_namespace_arn            = "arn:aws:appsync:us-east-2:111122223333:apis/abc/channelNamespace/ops"
  permissions_boundary_name    = "iamp-useast2-baseline-boundary-org"
  log_retention_days           = 14
  enable_xray                  = true
  accept_query_token           = true
  artifacts_bucket_name        = "placeholder-artifacts"
  cognito_user_pool_id         = "us-east-2_Mock12345"
  cognito_app_client_id        = "webclientwebclientweb000"
  cognito_public_app_client_id = "cliclientcliclientcli000"
  packages = {
    for name in ["core", "calculate", "authorizer", "handler", "ops-publisher"] :
    name => { key = "p/${name}.zip", sha256_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
  }
}

run "functions_equal_the_template" {
  command = apply

  assert {
    condition = tomap(output.function_names) == tomap({
      for name in ["calculate", "authorizer", "handler", "ops-publisher"] : name => "fnc-useast2-oecalc-ws-${name}-dev"
    })
    error_message = "Function names must equal the CloudFormation names."
  }

  assert {
    condition = [for f in [module.calculate, module.authorizer, module.handler, module.ops_publisher] :
      [f.effective_settings.memory_size, f.effective_settings.timeout]
    ] == [[256, 10], [128, 5], [256, 10], [256, 30]]
    error_message = "Memory and timeout must equal the template."
  }

  assert {
    condition = alltrue([for f in [module.calculate, module.authorizer, module.handler, module.ops_publisher] : (
      f.effective_settings.handler == "handler.lambda_handler" && !f.effective_settings.publish &&
      f.effective_settings.tracing_mode == "Active" && f.effective_settings.log_group_retention == 14 &&
      f.effective_settings.log_group_kms_key_id == var.kms_key_arn && length(f.effective_settings.alarms) == 0 &&
      f.effective_settings.role_boundary == "arn:aws:iam::111122223333:policy/iamp-useast2-baseline-boundary-org"
    )])
    error_message = "Every function has the common settings, an encrypted log group, the boundary and no alarm here."
  }

  assert {
    condition = [for f in [module.calculate, module.authorizer, module.handler, module.ops_publisher] :
      [for s in f.effective_settings.policy_document.Statement : s.Sid]
      ] == [
      ["WriteOwnLogs", "WriteTraces", "CalculationsWrite", "IdempotencyRecords", "UseKeyThroughTablesAndLogs"],
      ["WriteOwnLogs", "WriteTraces", "UseKeyThroughLogs"],
      ["WriteOwnLogs", "WriteTraces", "CalculationsWrite", "IdempotencyRecords", "PublishSessionEvents", "UseKeyThroughTablesAndLogs"],
      ["WriteOwnLogs", "WriteTraces", "ReadCalculationsStream", "PublishOperationEvents", "SendFailedBatches", "UseKeyThroughStreamQueueAndLogs"],
    ]
    error_message = "Each role has the statements of its template role and no other."
  }

  assert {
    condition = (
      module.authorizer.effective_settings.environment.ACCEPT_QUERY_TOKEN == "true" &&
      module.authorizer.effective_settings.environment.ALLOWED_CLIENT_IDS == "webclientwebclientweb000,cliclientcliclientcli000"
    )
    error_message = "The authorizer accepts the two clients and, in dev, the query token."
  }

  assert {
    condition     = module.ops_publisher.stream_mapping_id != null && module.calculate.stream_mapping_id == null && local.calculations_stream.batch_size == 10 && local.calculations_stream.maximum_retry_attempts == 3
    error_message = "Only the operations publisher reads the stream."
  }

  assert {
    condition = (
      module.core_layer.effective_settings.layer_name == "lyr-useast2-oecalc-ws-core-dev" &&
      !module.core_layer.effective_settings.skip_destroy
    )
    error_message = "The layer keeps its name and deletes old versions."
  }
}

run "no_query_token_variable_when_refused" {
  command = plan

  variables {
    accept_query_token = false
  }

  assert {
    condition     = !contains(keys(local.authorizer_environment), "ACCEPT_QUERY_TOKEN")
    error_message = "A refused query token leaves no variable, as in the template."
  }
}

run "equal_client_ids_are_refused" {
  command = plan

  variables {
    cognito_public_app_client_id = "webclientwebclientweb000"
  }

  expect_failures = [var.cognito_public_app_client_id]
}

run "a_query_token_outside_dev_is_refused" {
  command = plan

  variables {
    env_type = "prod"
  }

  expect_failures = [var.accept_query_token]
}
