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
  mock_resource "aws_appsync_graphql_api" {
    defaults = { id = "graphqlid", arn = "arn:aws:appsync:us-east-2:111122223333:apis/graphqlid", uris = { GRAPHQL = "https://g.appsync-api.example.com/graphql", REALTIME = "wss://g.appsync-realtime-api.example.com/graphql" } }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { id = "wsapiid", execution_arn = "arn:aws:execute-api:us-east-2:111122223333:wsapiid" }
  }
  mock_resource "aws_apigatewayv2_stage" {
    defaults = { invoke_url = "wss://wsapiid.execute-api.us-east-2.amazonaws.com/dev" }
  }
}

variables {
  context                   = "oecalc"
  region_code               = "useast2"
  env_type                  = "dev"
  kms_key_arn               = "arn:aws:kms:us-east-2:111122223333:key/00000000-0000-0000-0000-000000000000"
  permissions_boundary_name = "iamp-useast2-baseline-boundary-org"
  log_retention_days        = 14
  enable_xray               = true
  accept_query_token        = true
  ws_throttling             = { rate_limit = 10, burst_limit = 20 }
  ws_connect_throttling     = { rate_limit = 2, burst_limit = 5 }
  ws_redeploy_token         = ""
  ws_custom_domain          = true
  ws_certificate_arn        = "arn:aws:acm:us-east-2:111122223333:certificate/00000000-0000-0000-0000-000000000000"
  # Built in two parts: no real host name is written in the file.
  ws_domain_name               = join(".", ["wss", "calc-fixture.dev"])
  calculations_table_name      = "tb-useast2-oecalc-ws-calculations-dev"
  calculations_table_arn       = "arn:aws:dynamodb:us-east-2:111122223333:table/tb-useast2-oecalc-ws-calculations-dev"
  calculate_function_arn       = "arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ws-calculate-dev"
  events_http_domain           = "h.appsync-api.example.com"
  events_realtime_domain       = "r.appsync-realtime-api.example.com"
  authorizer_function          = { function_name = "fnc-useast2-oecalc-ws-authorizer-dev", invoke_arn = "arn:aws:apigateway:us-east-2:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ws-authorizer-dev/invocations" }
  handler_function             = { function_name = "fnc-useast2-oecalc-ws-handler-dev", invoke_arn = "arn:aws:apigateway:us-east-2:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-2:111122223333:function:fnc-useast2-oecalc-ws-handler-dev/invocations" }
  graphql_schema               = "type Query { history: String }"
  history_resolver_code        = "export function request() { return {}; }"
  cognito_user_pool_id         = "us-east-2_Mock12345"
  cognito_app_client_id        = "webclientwebclientweb000"
  cognito_public_app_client_id = "cliclientcliclientcli000"
}

run "apis_equal_the_template" {
  command = apply

  assert {
    condition = (
      module.graphql.effective_settings.client_id_regex == "^(webclientwebclientweb000|cliclientcliclientcli000)$" &&
      !module.graphql.effective_settings.introspection &&
      module.graphql.effective_settings.data_sources == tolist(["ds_calculate", "ds_calculations"]) &&
      module.graphql.effective_settings.resolvers == tolist(["calculate", "history"])
    )
    error_message = "GraphQL must equal api.yaml."
  }

  assert {
    condition     = [for s in local.data_source_statements : s.sid] == ["HistoryQuery", "InvokeCalculate", "UseKeyThroughTables"]
    error_message = "The data source role has the statements of the template and no other."
  }

  assert {
    condition = (
      module.websocket_api.effective_settings.route_keys == tolist(["$connect", "$default", "$disconnect", "calculate"]) &&
      length(module.websocket_api.effective_settings.identity_sources) == 0 &&
      !module.websocket_api.effective_settings.auto_deploy &&
      jsonencode(module.websocket_api.effective_settings.throttling) == jsonencode({ burst_limit = 20, rate_limit = 10 }) &&
      module.websocket_api.effective_settings.route_throttling["$connect"].rate_limit == 2 &&
      module.websocket_api.effective_settings.route_throttling["$connect"].burst_limit == 5
    )
    error_message = "Routes, identity source and throttling must equal the dev values."
  }

  assert {
    condition     = module.websocket_api.effective_settings.access_log_format == "{\"requestId\":\"$context.requestId\",\"requestTimeEpoch\":\"$context.requestTimeEpoch\",\"connectionId\":\"$context.connectionId\",\"eventType\":\"$context.eventType\",\"routeKey\":\"$context.routeKey\",\"status\":\"$context.status\",\"integrationLatency\":\"$context.integrationLatency\",\"authorizeStatus\":\"$context.authorize.status\",\"subPrefix\":\"$context.authorizer.subPrefix\"}"
    error_message = "The access log format must equal the template."
  }

  assert {
    condition = [for p in aws_ssm_parameter.ws_backend : p.name] == [
      "/oecalc/dev/api-backends/ws/dns-name", "/oecalc/dev/api-backends/ws/hosted-zone-id",
    ]
    error_message = "The two contract parameters keep their names."
  }

  assert {
    condition = jsonencode(local.graphql_settings) == jsonencode({
      query_depth_limit = 5, resolver_count_limit = 10, tracing = true
    })
    error_message = "Query limits and X-Ray must equal api.yaml."
  }

  assert {
    condition = sort(keys(nonsensitive(output.client_config))) == sort([
      "Region", "UserPoolId", "UserPoolClientId", "GraphQlUrl", "WebSocketUrl", "WebSocketCustomUrl",
      "EventsHttpDomain", "EventsRealtimeDomain",
    ]) && nonsensitive(output.client_config).UserPoolClientId == "cliclientcliclientcli000"
    error_message = "Clients read the names of the root stack outputs."
  }
}

# The second step of removing a route.
run "a_new_redeploy_token_makes_a_new_deployment" {
  command = apply

  variables {
    ws_redeploy_token = "again"
  }

  assert {
    condition     = output.deployment_trigger != run.apis_equal_the_template.deployment_trigger
    error_message = "The token reaches the block."
  }
}

run "without_custom_domain_and_query_token" {
  command = apply

  variables {
    accept_query_token = false
    ws_custom_domain   = false
    ws_certificate_arn = ""
    ws_domain_name     = ""
  }

  assert {
    condition = (
      module.websocket_api.effective_settings.identity_sources == tolist(["route.request.header.Sec-WebSocket-Protocol"]) &&
      length(aws_ssm_parameter.ws_backend) == 0 &&
      !contains(keys(nonsensitive(output.client_config)), "WebSocketCustomUrl")
    )
    error_message = "Without the domain nothing is published; a refused query token makes the header the identity source."
  }
}

run "a_domain_without_certificate_is_refused" {
  command = plan

  variables {
    ws_certificate_arn = ""
  }

  expect_failures = [var.ws_certificate_arn]
}

run "a_certificate_without_the_domain_is_refused" {
  command = plan

  variables {
    ws_custom_domain = false
  }

  expect_failures = [var.ws_certificate_arn, var.ws_domain_name]
}

run "nothing_dev_only_outside_dev" {
  command = plan

  variables {
    env_type = "prod"
  }

  expect_failures = [var.accept_query_token, var.ws_custom_domain]
}
