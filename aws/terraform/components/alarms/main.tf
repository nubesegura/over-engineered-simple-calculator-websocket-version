# The six alarms of the templates (api.yaml and ops.yaml), each with ALARM and OK actions.
locals {
  workload = "ws"

  errors = {
    calculate     = "The calculate function reported errors"
    authorizer    = "The WebSocket authorizer function reported errors"
    handler       = "The WebSocket handler function reported errors"
    ops-publisher = "The operations publisher function reported errors"
  }

  common = {
    evaluation_periods = 1
    treat_missing_data = "notBreaching"
  }

  error_alarms = {
    for name, description in local.errors : "${name}-errors" => merge(local.common, {
      descriptor          = "${local.workload}-${name}-errors"
      description         = description
      comparison_operator = "GreaterThanThreshold"
      threshold           = 0
      metric = {
        namespace   = "AWS/Lambda"
        metric_name = "Errors"
        statistic   = "Sum"
        period      = 300
        dimensions  = { FunctionName = var.function_names[name] }
      }
      metric_queries = null
    })
  }

  # Query id -> function. One alarm over the sum of the four functions.
  throttle_queries = [["calculate", "calculate"], ["authorizer", "authorizer"], ["handler", "handler"], ["publisher", "ops-publisher"]]

  alarms = merge(local.error_alarms, {
    throttles = merge(local.common, {
      descriptor          = "${local.workload}-throttles"
      description         = "At least one function invocation was throttled"
      comparison_operator = "GreaterThanThreshold"
      threshold           = 0
      metric              = null
      metric_queries = concat(
        [for query in local.throttle_queries : {
          id          = query[0]
          label       = null
          return_data = false
          expression  = null
          metric = {
            namespace   = "AWS/Lambda"
            metric_name = "Throttles"
            statistic   = "Sum"
            period      = 300
            dimensions  = { FunctionName = var.function_names[query[1]] }
          }
        }],
        [{
          id          = "total"
          label       = "Throttles of the four functions"
          return_data = true
          expression  = join(" + ", [for query in local.throttle_queries : "FILL(${query[0]}, 0)"])
          metric      = null
        }],
      )
    })
    ops-publisher-dlq = merge(local.common, {
      descriptor          = "${local.workload}-ops-publisher-dlq"
      description         = "Messages are waiting in the operations publisher dead-letter queue"
      comparison_operator = "GreaterThanOrEqualToThreshold"
      threshold           = 1
      metric = {
        namespace   = "AWS/SQS"
        metric_name = "ApproximateNumberOfMessagesVisible"
        statistic   = "Maximum"
        period      = 60
        dimensions  = { QueueName = var.dlq_name }
      }
      metric_queries = null
    })
  })
}

module "alarms" {
  source = "git::https://github.com/nubesegura/nubesegura-terraform-modules.git//blocks/aws/cloudwatch-alarm?ref=v1.0.0"

  context           = var.context
  region_code       = var.region_code
  env_type          = var.env_type
  alarms            = local.alarms
  alarm_action_arns = [var.alerts_topic_arn]
  ok_action_arns    = [var.alerts_topic_arn]
}
