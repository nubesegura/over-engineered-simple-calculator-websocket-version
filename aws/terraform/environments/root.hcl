# Run every unit with --backend-require-bootstrap, never --backend-bootstrap: the state bucket belongs to the account
# baseline and is never created, tagged or changed here. Its name comes from TG_STATE_BUCKET, which the caller reads
# from SSM /addons/org/tfstate/bucket-name. No hooks and no run_cmd.
locals {
  env_vars = read_terragrunt_config(find_in_parent_folders("env.hcl"))
  env      = local.env_vars.locals.env
  region   = local.env_vars.locals.aws_region

  # Naming convention: <acronym>-<region>-<context>[-<descriptor>]-<env-type>.
  # `context` is the same in every environment, so it lives here and not in env.hcl.
  context     = "oecalc"
  region_code = replace(local.region, "-", "")

  state_bucket = get_env("TG_STATE_BUCKET", "")
  checked_state_bucket = (
    local.state_bucket != "" ? local.state_bucket :
    tonumber("owner action: account baseline (the state bucket name TG_STATE_BUCKET is empty)")
  )

  # Mandatory business tags (team standard). repo-name must equal the GitHub repository name
  # (the IaC job of aws-ci.yml checks the tags against the dev parameter file).
  mandatory_tags = {
    "team-owner"   = "nube-segura"
    "project-name" = "over-engineered-calculator"
    "app-name"     = "calc-websocket"
    "repo-name"    = "over-engineered-simple-calculator-websocket-version"
    "env-type"     = local.env
  }
}

generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
provider "aws" {
  region = "${local.region}"

  default_tags {
    tags = {
      "team-owner"   = "${local.mandatory_tags["team-owner"]}"
      "project-name" = "${local.mandatory_tags["project-name"]}"
      "app-name"     = "${local.mandatory_tags["app-name"]}"
      "repo-name"    = "${local.mandatory_tags["repo-name"]}"
      "env-type"     = "${local.mandatory_tags["env-type"]}"
    }
  }
}
EOF
}

remote_state {
  backend = "s3"
  generate = {
    path      = "backend.tf"
    if_exists = "overwrite_terragrunt"
  }
  config = {
    bucket = local.checked_state_bucket
    # Forward slashes on every OS: on Windows path_relative_to_include() returns backslashes, which would point a local run
    # at a different state key than the CI.
    key    = "over-engineered-simple-calculator-websocket-version/${replace(path_relative_to_include(), "\\", "/")}/terraform.tfstate"
    region = local.region
    # No `encrypt` here on purpose: with it and no key, Terraform asks for SSE-S3 and overrides the bucket default
    # (SSE-KMS). Without it no encryption header is sent and the default of the baseline bucket applies.
    use_lockfile          = true # Native S3 locking
    disable_bucket_update = true
  }
}

# Naming inputs shared by every unit (merged with the unit and common inputs).
inputs = {
  context     = local.context
  region_code = local.region_code
  env_type    = local.env
}
