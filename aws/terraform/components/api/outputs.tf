# The names of the outputs of the CloudFormation root stack: the command line and the end-to-end scripts read them.
output "client_config" {
  description = "Values that the clients need."
  sensitive   = true
  value = merge(
    {
      Region               = data.aws_region.current.region
      UserPoolId           = var.cognito_user_pool_id
      UserPoolClientId     = var.cognito_public_app_client_id
      GraphQlUrl           = module.graphql.graphql_url
      WebSocketUrl         = module.websocket_api.stage_url
      EventsHttpDomain     = var.events_http_domain
      EventsRealtimeDomain = var.events_realtime_domain
    },
    var.ws_custom_domain ? { WebSocketCustomUrl = module.websocket_api.domain_url } : {},
  )
}

output "deployment_trigger" {
  description = "Hash that makes a new WebSocket deployment."
  value       = module.websocket_api.effective_settings.deployment_trigger
}
