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

variable "table_point_in_time_recovery" {
  type        = bool
  description = "Point-in-time recovery of the calculations table (prod control)."
}

variable "table_deletion_protection" {
  type        = bool
  description = "Deletion protection of both tables (prod control)."
}

variable "table_contributor_insights" {
  type        = bool
  description = "Contributor Insights of the calculations table (prod control)."
}
