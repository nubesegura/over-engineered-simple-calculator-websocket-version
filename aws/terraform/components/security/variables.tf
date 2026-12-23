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

variable "kms_deletion_window_days" {
  type        = number
  description = "Pending deletion window of the key in days."
}

variable "deploy_role_name" {
  type        = string
  description = "Name (with its path, when it has one) of the deployment role; used only in key policy conditions."

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_/-]{1,512}$", var.deploy_role_name))
    error_message = "deploy_role_name must be a role name without wildcards."
  }
}

variable "api_gateway_logs_role_arn" {
  type        = string
  description = "Role that API Gateway uses to write logs (account setting); empty when the account has none."
  default     = ""

  validation {
    condition     = can(regex("^(arn:[a-z-]+:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+)?$", var.api_gateway_logs_role_arn))
    error_message = "api_gateway_logs_role_arn must be empty or an IAM role ARN."
  }
}
