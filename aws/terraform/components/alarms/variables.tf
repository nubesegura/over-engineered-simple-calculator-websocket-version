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

variable "alerts_topic_arn" {
  type        = string
  description = "Topic of the alarm and OK actions."
}

variable "dlq_name" {
  type        = string
  description = "Dead-letter queue of the operations publisher."
}

variable "function_names" {
  type        = map(string)
  description = "Names of the four functions (calculate, authorizer, handler, ops-publisher)."
}
