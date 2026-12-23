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

variable "support_email" {
  type        = string
  description = "Address that receives the alerts. From the environment, never stored in a file."
  sensitive   = true

  # The rule of root.yaml: without it the topic block would create no subscription and report nothing.
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+$", var.support_email))
    error_message = "support_email must not be empty and must be an e-mail address."
  }
}

variable "permissions_boundary_name" {
  type        = string
  description = "Permissions boundary of the logs role."
}

variable "ops_handlers_code" {
  type        = string
  description = "APPSYNC_JS handlers of the ops namespace, read from aws/src."
}

variable "log_retention_days" {
  type        = number
  description = "Retention of the log group in days."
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
