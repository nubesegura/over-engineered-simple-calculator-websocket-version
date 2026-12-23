# The six alarms. Applied last: every name comes from another unit.
locals {
  mock_apply    = get_env("TG_DESTROY", "false") == "true" ? ["apply"] : []
  mock_commands = get_env("TG_ALLOW_MOCKS", "false") == "true" ? concat(["init", "validate", "plan", "show"], local.mock_apply) : ["init", "validate"]
}

terraform {
  source = "${get_repo_root()}/aws/terraform//components/alarms"
}

dependency "data" {
  config_path = "../data"
  mock_outputs = {
    ops_publisher_dlq_name = "sqs-mock"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

dependency "ops" {
  config_path = "../ops"
  mock_outputs = {
    alerts_topic_arn = "arn:aws:sns:us-east-2:111122223333:sns-mock"
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

dependency "functions" {
  config_path = "../functions"
  mock_outputs = {
    function_names = { calculate = "fnc-mock-calculate", authorizer = "fnc-mock-authorizer", handler = "fnc-mock-handler", ops-publisher = "fnc-mock-publisher" }
  }
  mock_outputs_allowed_terraform_commands = local.mock_commands
  mock_outputs_merge_strategy_with_state  = "shallow"
}

inputs = {
  alerts_topic_arn = dependency.ops.outputs.alerts_topic_arn
  dlq_name         = dependency.data.outputs.ops_publisher_dlq_name
  function_names   = dependency.functions.outputs.function_names
}
