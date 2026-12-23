locals {
  functions = {
    calculate     = module.calculate
    authorizer    = module.authorizer
    handler       = module.handler
    ops-publisher = module.ops_publisher
  }
}

output "function_names" {
  description = "Function names (alarm dimensions, invoke permissions)."
  value       = { for name, function in local.functions : name => function.function_name }
}

output "function_arns" {
  description = "Function ARNs (GraphQL data source)."
  value       = { for name, function in local.functions : name => function.function_arn }
}

output "invoke_arns" {
  description = "Invoke ARNs (WebSocket authorizer and integrations)."
  value       = { for name, function in local.functions : name => function.invoke_arn }
}
