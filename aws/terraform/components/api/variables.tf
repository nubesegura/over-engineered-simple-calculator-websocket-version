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

variable "permissions_boundary_name" {
  type        = string
  description = "Permissions boundary of every role."
}

variable "calculations_table_name" {
  type        = string
  description = "Calculations table name."
}

variable "calculations_table_arn" {
  type        = string
  description = "Calculations table ARN."
}

variable "calculate_function_arn" {
  type        = string
  description = "Function behind the calculate mutation."
}

variable "events_http_domain" {
  type        = string
  description = "HTTP domain of the Events API (client configuration)."
}

variable "events_realtime_domain" {
  type        = string
  description = "Real-time domain of the Events API (client configuration)."
}

variable "graphql_schema" {
  type        = string
  description = "GraphQL schema, read from aws/src."
}

variable "history_resolver_code" {
  type        = string
  description = "APPSYNC_JS code of the history resolver, read from aws/src."
}

variable "ws_redeploy_token" {
  type        = string
  description = "Any new value forces a new WebSocket deployment (needed after removing a route)."
}

variable "authorizer_function" {
  type        = object({ function_name = string, invoke_arn = string })
  description = "Authorizer of the connect route."
}

variable "handler_function" {
  type        = object({ function_name = string, invoke_arn = string })
  description = "Function behind every route."
}

variable "ws_throttling" {
  type        = object({ rate_limit = number, burst_limit = number })
  description = "Throttling of the stage."
}

variable "ws_connect_throttling" {
  type        = object({ rate_limit = number, burst_limit = number })
  description = "Lower throttling of the connect route."
}

variable "log_retention_days" {
  type        = number
  description = "Retention of the log groups in days."
}

variable "enable_xray" {
  type        = bool
  description = "Active tracing on the GraphQL API."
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

# The custom domain guards of root.yaml: dev only, and certificate and host both present or both absent.
variable "ws_custom_domain" {
  type        = bool
  description = "Create the WebSocket custom domain and publish its target."

  validation {
    condition     = !var.ws_custom_domain || var.env_type == "dev"
    error_message = "The custom domain is dev only."
  }
}

variable "ws_certificate_arn" {
  type        = string
  description = "Regional certificate of the custom domain, supplied at run time; empty without the domain."

  validation {
    condition     = var.ws_custom_domain ? can(regex("^arn:[a-z-]+:acm:[a-z0-9-]+:[0-9]{12}:certificate/[0-9a-f-]{36}$", var.ws_certificate_arn)) : var.ws_certificate_arn == ""
    error_message = "The custom domain needs a certificate ARN, and without it none may be given."
  }
}

variable "ws_domain_name" {
  type        = string
  description = "Host name of the custom domain, supplied at run time; empty without the domain."

  validation {
    condition     = var.ws_custom_domain ? can(regex("^wss\\.[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", var.ws_domain_name)) : var.ws_domain_name == ""
    error_message = "The custom domain needs a wss host name, and without it none may be given."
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
