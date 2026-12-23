output "calculations_table_name" {
  description = "Calculations table name."
  value       = module.calculations_table.table_name
}

output "calculations_table_arn" {
  description = "Calculations table ARN."
  value       = module.calculations_table.table_arn
}

output "calculations_stream_arn" {
  description = "Stream of the calculations table."
  value       = module.calculations_table.stream_arn
}

output "idempotency_table_name" {
  description = "Idempotency table name."
  value       = module.idempotency_table.table_name
}

output "idempotency_table_arn" {
  description = "Idempotency table ARN."
  value       = module.idempotency_table.table_arn
}

output "ops_publisher_dlq_arn" {
  description = "Dead-letter queue ARN."
  value       = module.ops_publisher_dlq.queue_arn
}

output "ops_publisher_dlq_name" {
  description = "Dead-letter queue name (alarm dimension)."
  value       = module.ops_publisher_dlq.queue_name
}
