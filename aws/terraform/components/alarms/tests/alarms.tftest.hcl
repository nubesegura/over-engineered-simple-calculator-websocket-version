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
  context          = "oecalc"
  region_code      = "useast2"
  env_type         = "dev"
  alerts_topic_arn = "arn:aws:sns:us-east-2:111122223333:sns-useast2-oecalc-ws-alerts-dev"
  dlq_name         = "sqs-useast2-oecalc-ws-ops-publisher-dlq-dev"
  function_names = {
    for name in ["calculate", "authorizer", "handler", "ops-publisher"] : name => "fnc-useast2-oecalc-ws-${name}-dev"
  }
}

run "the_six_alarms_of_the_template" {
  command = apply

  assert {
    condition     = module.alarms.effective_settings.alarm_count == 6
    error_message = "There are six alarms."
  }

  assert {
    condition = sort(values(module.alarms.alarm_names)) == tolist([
      "alrm-useast2-oecalc-ws-authorizer-errors-dev", "alrm-useast2-oecalc-ws-calculate-errors-dev",
      "alrm-useast2-oecalc-ws-handler-errors-dev", "alrm-useast2-oecalc-ws-ops-publisher-dlq-dev",
      "alrm-useast2-oecalc-ws-ops-publisher-errors-dev", "alrm-useast2-oecalc-ws-throttles-dev",
    ])
    error_message = "Names must equal the CloudFormation names."
  }

  # [metric, statistic, period, threshold, operator, description]
  assert {
    condition = jsonencode({
      for key, a in local.alarms : key => [a.metric.metric_name, a.metric.statistic, a.metric.period, a.threshold, a.comparison_operator, a.description]
      if key != "throttles"
      }) == jsonencode({
      authorizer-errors    = ["Errors", "Sum", 300, 0, "GreaterThanThreshold", "The WebSocket authorizer function reported errors"]
      calculate-errors     = ["Errors", "Sum", 300, 0, "GreaterThanThreshold", "The calculate function reported errors"]
      handler-errors       = ["Errors", "Sum", 300, 0, "GreaterThanThreshold", "The WebSocket handler function reported errors"]
      ops-publisher-dlq    = ["ApproximateNumberOfMessagesVisible", "Maximum", 60, 1, "GreaterThanOrEqualToThreshold", "Messages are waiting in the operations publisher dead-letter queue"]
      ops-publisher-errors = ["Errors", "Sum", 300, 0, "GreaterThanThreshold", "The operations publisher function reported errors"]
    })
    error_message = "Metric, period, threshold and text must equal the templates."
  }

  assert {
    condition = (
      [for q in local.alarms.throttles.metric_queries : q.id] == ["calculate", "authorizer", "handler", "publisher", "total"] &&
      local.alarms.throttles.metric_queries[4].expression == "FILL(calculate, 0) + FILL(authorizer, 0) + FILL(handler, 0) + FILL(publisher, 0)" &&
      local.alarms.throttles.metric_queries[4].return_data &&
      local.alarms.throttles.metric_queries[3].metric.dimensions.FunctionName == "fnc-useast2-oecalc-ws-ops-publisher-dev" &&
      alltrue([for a in local.alarms : a.evaluation_periods == 1 && a.treat_missing_data == "notBreaching"])
    )
    error_message = "The throttle alarm sums the four functions, as in the template."
  }
}

# A swapped function or queue, or another throttle limit, must not pass.
run "each_alarm_watches_its_own_resource" {
  command = plan

  assert {
    condition = jsonencode({
      for key, a in local.alarms : key => a.metric.dimensions if key != "throttles"
      }) == jsonencode({
      authorizer-errors    = { FunctionName = "fnc-useast2-oecalc-ws-authorizer-dev" }
      calculate-errors     = { FunctionName = "fnc-useast2-oecalc-ws-calculate-dev" }
      handler-errors       = { FunctionName = "fnc-useast2-oecalc-ws-handler-dev" }
      ops-publisher-dlq    = { QueueName = "sqs-useast2-oecalc-ws-ops-publisher-dlq-dev" }
      ops-publisher-errors = { FunctionName = "fnc-useast2-oecalc-ws-ops-publisher-dev" }
    })
    error_message = "Each alarm watches the resource of the template."
  }

  assert {
    condition = (
      local.alarms.throttles.threshold == 0 &&
      local.alarms.throttles.comparison_operator == "GreaterThanThreshold" &&
      [for q in slice(local.alarms.throttles.metric_queries, 0, 4) : q.metric.dimensions.FunctionName] == [
        for name in ["calculate", "authorizer", "handler", "ops-publisher"] : "fnc-useast2-oecalc-ws-${name}-dev"
      ]
    )
    error_message = "The throttle alarm fires on the first throttle of any of the four functions."
  }
}
