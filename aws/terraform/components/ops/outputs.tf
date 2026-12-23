output "alerts_topic_arn" {
  description = "Alerts topic ARN."
  value       = module.alerts.topic_arn
}

output "events_http_domain" {
  description = "HTTP domain of the Events API (publish endpoint)."
  value       = module.events.http_domain
}

output "events_realtime_domain" {
  description = "Real-time domain of the Events API (subscribers)."
  value       = module.events.realtime_domain
}

output "ops_namespace_arn" {
  description = "ARN of the ops channel namespace."
  value       = module.events.namespace_arns["ops"]
}
