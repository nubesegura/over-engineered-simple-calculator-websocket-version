# DEV environment configuration. Every environment difference lives here; units and common hold none. This tree is
# deployed to dev only (prod stays on CloudFormation). Values equal aws/cloudformation/parameters/dev-us-east-2.json;
# each later unit adds the values that it reads.
locals {
  env        = "dev"
  aws_region = "us-east-2"

  # --- Account baseline (read, never created here) ---
  permissions_boundary_name = "iamp-useast2-baseline-boundary-org"
  # Named in key policy conditions only.
  deploy_role_name = "iamr-useast2-baseline-githubdeploy-org"
  # Role of the API Gateway account setting, read by the caller at run time; empty when the account has none.
  api_gateway_logs_role_arn = get_env("TG_APIGW_LOGS_ROLE_ARN", "")

  log_retention_days = 14

  # --- Data ---
  kms_deletion_window_days = 7
  # Prod-only protections of the tables, off in dev.
  table_point_in_time_recovery = false
  table_deletion_protection    = false
  table_contributor_insights   = false

  # --- Functions ---
  enable_xray = true
  # Dev-only transport of the browser token (query string).
  accept_query_token = true

  # --- WebSocket API ---
  ws_throttling         = { rate_limit = 10, burst_limit = 20 }
  ws_connect_throttling = { rate_limit = 2, burst_limit = 5 }
  # Change it to force a deployment: the second step of removing a route.
  ws_redeploy_token = ""
  # Custom domain of dev. Certificate and host are read by the caller at run time and never written here.
  ws_custom_domain   = true
  ws_certificate_arn = get_env("TG_WS_CERTIFICATE_ARN", "")
  ws_domain_name     = get_env("TG_WS_DOMAIN_NAME", "")

  # --- Identity and alerts ---
  # Environment only: GitHub secrets in the workflows, an untracked .env (sourced) in local runs.
  support_email                = get_env("SUPPORT_EMAIL", "")
  cognito_user_pool_id         = get_env("COGNITO_USER_POOL_ID", "")
  cognito_app_client_id        = get_env("COGNITO_APP_CLIENT_ID", "")
  cognito_public_app_client_id = get_env("COGNITO_PUBLIC_APP_CLIENT_ID", "")
}
