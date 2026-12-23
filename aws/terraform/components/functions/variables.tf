variable "context" {
  type        = string
  description = "Functional context shared by every resource of the workload (naming segment)."
}

variable "region_code" {
  type        = string
  description = "Region code without dashes (naming segment)."
}

variable "env_type" {
  type        = string
  description = "Environment type, always the last segment of every name."
}

variable "kms_key_arn" {
  type        = string
  description = "Key of the environment, from the security unit."
}

variable "calculations_table_name" {
  type        = string
  description = "Calculations table name."
}

variable "calculations_table_arn" {
  type        = string
  description = "Calculations table ARN."
}

variable "calculations_stream_arn" {
  type        = string
  description = "Stream of the calculations table."
}

variable "idempotency_table_name" {
  type        = string
  description = "Idempotency table name."
}

variable "idempotency_table_arn" {
  type        = string
  description = "Idempotency table ARN."
}

variable "ops_publisher_dlq_arn" {
  type        = string
  description = "Dead-letter queue of the operations publisher."
}

variable "alerts_topic_arn" {
  type        = string
  description = "Alerts topic ARN."
}

variable "events_http_domain" {
  type        = string
  description = "HTTP domain of the Events API."
}

variable "ops_namespace_arn" {
  type        = string
  description = "ARN of the ops channel namespace."
}

variable "permissions_boundary_name" {
  type        = string
  description = "Permissions boundary of every role."
}

variable "artifacts_bucket_name" {
  type        = string
  description = "Bucket that holds the packages."
}

variable "log_retention_days" {
  type        = number
  description = "Retention of the log groups in days."
}

variable "enable_xray" {
  type        = bool
  description = "Active tracing on the functions."
}

variable "accept_query_token" {
  type        = bool
  description = "Accept the token as a query parameter on the WebSocket connection (dev only)."

  # The rule ProdNoQueryToken of root.yaml.
  validation {
    condition     = !var.accept_query_token || var.env_type == "dev"
    error_message = "The token is accepted in the query string in dev only."
  }
}

variable "packages" {
  type        = map(object({ key = string, sha256_b64 = string }))
  description = "Object key and base64 SHA-256 of the layer (core) and of each function package."

  validation {
    condition     = toset(keys(var.packages)) == toset(["core", "calculate", "authorizer", "handler", "ops-publisher"])
    error_message = "packages must hold core, calculate, authorizer, handler and ops-publisher."
  }
}

# The identity guards of root.yaml.
variable "cognito_user_pool_id" {
  type        = string
  description = "Id of the shared user pool (not a secret)."

  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-[0-9]_[A-Za-z0-9]+$", var.cognito_user_pool_id))
    error_message = "cognito_user_pool_id must be a user pool id."
  }
}

variable "cognito_app_client_id" {
  type        = string
  description = "App client id of the web page, one of the two accepted clients."

  validation {
    condition     = can(regex("^[a-z0-9]{20,128}$", var.cognito_app_client_id))
    error_message = "cognito_app_client_id must be an app client id."
  }
}

variable "cognito_public_app_client_id" {
  type        = string
  description = "App client id of the public command-line client, the other accepted client."

  validation {
    condition     = can(regex("^[a-z0-9]{20,128}$", var.cognito_public_app_client_id))
    error_message = "cognito_public_app_client_id must be an app client id."
  }

  validation {
    condition     = var.cognito_public_app_client_id != var.cognito_app_client_id
    error_message = "The two app client ids must differ (a copy error would drop one of the two clients)."
  }
}
