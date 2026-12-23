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
