#!/usr/bin/env bash
# The ONLY place where the commands of the CI jobs are written. The workflows ci.yml and aws-ci.yml set up Python and
# call `bash scripts/ci_local.sh <job>`; the local run calls the same script, so both run the same commands. The
# deploy and destroy workflows, azure-ci.yml, custom-rules-scan.yml and the generated security-scan.yml are not here.
#
# Usage: bash scripts/ci_local.sh [job ...]
#   jobs (same names as the workflow jobs): governance actionlint docs python cloudformation terraform scripts
#   no argument runs every job; every job runs even when an earlier one fails, a table closes the run and the exit
#   code is not zero when any job failed. Run it from anywhere: it changes to the repository root.
# Environment variables (all optional):
#   CI_ENV_DIR   folder of the tool environments (default: <repository>/.venv/ci, git-ignored)
#   CI_PYTHON    interpreter to create the environments with (default: python<PYTHON_VERSION> on PATH)
#   REPO_NAME    GitHub repository name for the repo-name check (default: REPOSITORY_NAME of versions.env)
# Tool versions: scripts/ci/versions.env (not Python packages) and the requirements files and locks. Every tool
# environment is created here from those files (the locks with --require-hashes), never assumed to exist.
# Needs: Python at the pinned version, git, curl, jq, node; network for the installs; shellcheck is optional. The
# terraform job needs terraform and terragrunt on PATH (CI installs the pinned versions).
# No AWS credentials are used: they are removed from the environment of the jobs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ALL_JOBS=(governance actionlint docs python cloudformation terraform scripts)
ENV_DIR="${CI_ENV_DIR:-$ROOT/.venv/ci}"
RUN_DIR=""
TEMPLATES=aws/cloudformation/templates
TF_DIR=aws/terraform

log() { printf '\n==> %s\n' "$*"; }
fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

# Reads scripts/ci/versions.env as plain KEY=value lines (never sourced: a line that is not that shape is an error).
load_versions() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in '' | '#'*) continue ;; esac
    [[ "$line" =~ ^[A-Z][A-Z0-9_]*=[A-Za-z0-9._-]+$ ]] || fail "scripts/ci/versions.env: unexpected line: $line"
    export "${line?}"
  done < scripts/ci/versions.env
  : "${PYTHON_VERSION:?missing in scripts/ci/versions.env}"
  : "${ACTIONLINT_VERSION:?missing in scripts/ci/versions.env}"
  : "${ACTIONLINT_SHA256:?missing in scripts/ci/versions.env}"
  : "${TERRAFORM_VERSION:?missing in scripts/ci/versions.env}"
  : "${TERRAGRUNT_VERSION:?missing in scripts/ci/versions.env}"
  : "${REPOSITORY_NAME:?missing in scripts/ci/versions.env}"
}

# The jobs never see cloud or token credentials, and the SDKs are pointed at empty files.
clean_environment() {
  local name
  for name in $(compgen -e); do
    case "$name" in AWS_* | AZURE_* | ARM_* | GOOGLE_* | GH_TOKEN | GITHUB_TOKEN | SNYK_TOKEN) unset "$name" ;; esac
  done
  export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
  export PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
}

# Prints the path of an interpreter whose version is exactly PYTHON_VERSION.
find_python() {
  local candidate path
  for candidate in "${CI_PYTHON:-}" "python${PYTHON_VERSION}" python3 python; do
    [ -n "$candidate" ] || continue
    path="$(command -v "$candidate" 2> /dev/null)" || continue
    if "$path" -c 'import sys; sys.exit(0 if "%d.%d" % sys.version_info[:2] == sys.argv[1] else 1)' \
      "$PYTHON_VERSION" 2> /dev/null; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  fail "Python $PYTHON_VERSION not found (set CI_PYTHON to an interpreter of that version)"
}

# ensure_env <name> <file>... -- <pip install argument>...
# Creates $ENV_DIR/<name> and runs one `pip install` with the arguments. The environment is rebuilt from scratch
# whenever the interpreter, the arguments or the content of any listed file changed (a stamp holds their hash).
ensure_env() {
  local name="$1" dir stamp want have python
  shift
  local stamp_files=()
  while [ "$1" != "--" ]; do
    stamp_files+=("$1")
    shift
  done
  shift
  dir="$ENV_DIR/$name"
  python="$(find_python)"
  want="$({
    "$python" --version
    printf '%s\n' "$@"
    cat "${stamp_files[@]}"
  } | sha256sum | cut -d' ' -f1)"
  stamp="$dir/.stamp"
  have="$(cat "$stamp" 2> /dev/null || true)"
  if [ "$want" != "$have" ] || [ ! -x "$dir/bin/python" ]; then
    log "Create the '$name' environment ($("$python" --version))"
    rm -rf "$dir"
    mkdir -p "$ENV_DIR"
    "$python" -m venv "$dir"
    timeout 900 "$dir/bin/python" -m pip install --timeout 30 --retries 3 "$@"
    printf '%s\n' "$want" > "$stamp"
  fi
}

# Backend and CLI: the dev set plus both packages in editable mode (same as the local setup).
env_backend() {
  ensure_env backend aws/src/requirements-dev.txt aws/src/calc_core/pyproject.toml cli/pyproject.toml -- \
    -r "$ROOT/aws/src/requirements-dev.txt" -e "$ROOT/aws/src/calc_core" -e "$ROOT/cli"
}

# Deploy scripts, their tests, the template tests, the diagram builders and the e2e driver tests.
env_dev() {
  ensure_env dev aws/scripts/requirements.txt aws/scripts/requirements-dev.txt -- \
    -r "$ROOT/aws/scripts/requirements-dev.txt"
}

# cfn-lint and the SAM CLI, hash-locked.
env_cfn() {
  ensure_env cfn aws/scripts/locks/requirements-cfn.txt -- \
    --require-hashes -r "$ROOT/aws/scripts/locks/requirements-cfn.txt"
}

# ---------------------------------------------------------------------------------------------------------------
# ci.yml

job_governance() {
  local forbidden tracked_ignored dirs missing=0 dir path found file env_name key expected files=()
  expected="${REPO_NAME:-$REPOSITORY_NAME}"

  log "[governance] No sensitive files in the index"
  # scripts/ci/versions.env holds only tool versions; load_versions rejects any line that is not KEY=value.
  forbidden="$(git ls-files | grep -vE '(^|/)\.env\.example$|^scripts/ci/versions\.env$' |
    grep -E '(\.env|secrets\.yml|\.pem|\.key|\.pfx|\.p12)$|(^|/)(\.env\.[^/]+|id_rsa[^/]*)$' || true)"
  [ -z "$forbidden" ] || fail "Sensitive files found in repository index: $forbidden"
  echo "No sensitive secrets files found."

  log "[governance] No ignored file is tracked"
  # Files that stay on each developer's machine are ignored by .gitignore; a tracked file that matches an ignore
  # rule means one of them was added by force.
  tracked_ignored="$(git ls-files --cached --ignored --exclude-standard || true)"
  [ -z "$tracked_ignored" ] || fail "Tracked files match .gitignore: $tracked_ignored"
  echo "No tracked file matches .gitignore."

  log "[governance] Parameter files match the repository"
  # Each parameter file is named <env>-<region>.json and carries the five mandatory tags; its repo-name must be this
  # repository and its env-type must be the environment in the file name.
  shopt -s nullglob
  files=(aws/cloudformation/parameters/*.json)
  shopt -u nullglob
  [ "${#files[@]}" -gt 0 ] || fail "No parameter file found in aws/cloudformation/parameters"
  for file in "${files[@]}"; do
    env_name="$(basename "$file" | cut -d- -f1)"
    for key in team-owner project-name app-name repo-name env-type; do
      jq -e --arg key "$key" '.Tags[$key] | type == "string" and length > 0' "$file" > /dev/null ||
        fail "$file: Mandatory tag '$key' is missing or empty"
    done
    [ "$(jq -r '.Tags["repo-name"]' "$file")" = "$expected" ] ||
      fail "$file: Tag 'repo-name' does not match the repository name ($expected)"
    [ "$(jq -r '.Tags["env-type"]' "$file")" = "$env_name" ] ||
      fail "$file: Tag 'env-type' does not match the environment in the file name ($env_name)"
  done
  echo "Parameter files carry the mandatory tags; repo-name = $expected"

  log "[governance] The Terraform tags equal the dev parameter file"
  for key in team-owner project-name app-name repo-name; do
    grep -qE "^ +\"$key\" += \"$(jq -r --arg key "$key" '.Tags[$key]' aws/cloudformation/parameters/dev-us-east-2.json)\"$" \
      "$TF_DIR/environments/root.hcl" || fail "$TF_DIR/environments/root.hcl: tag '$key' differs from the dev parameter file"
  done
  echo "root.hcl carries the tags of the dev parameter file."

  log "[governance] Dependabot directories exist"
  # Every directory listed in .github/dependabot.yml (directory: or directories:, globs included) must exist,
  # otherwise Dependabot silently skips it.
  dirs="$(awk '
    /^[[:space:]]*(#|$)/ { next }
    /^[[:space:]]*directory:/ { print $2; list = 0; next }
    /^[[:space:]]*directories:/ { list = 1; next }
    list && /^[[:space:]]*-[[:space:]]/ { print $2; next }
    { list = 0 }
  ' .github/dependabot.yml | tr -d "\"'")"
  [ -n "$dirs" ] || fail "No directory found in the Dependabot configuration"
  while IFS= read -r dir; do
    path=".${dir%/}"
    if [[ "$path" == *[*?[]* ]]; then
      shopt -s globstar
      compgen -G "$path/" > /dev/null && found=1 || found=0
    else
      [ -d "$path" ] && found=1 || found=0
    fi
    if [ "$found" -eq 0 ]; then
      echo "::error file=.github/dependabot.yml::Dependabot directory '$dir' does not exist"
      missing=1
    fi
  done <<< "$dirs"
  [ "$missing" -eq 0 ] || fail "Dependabot directory missing"
  echo "Every Dependabot directory exists."
}

job_actionlint() {
  local dir="$ENV_DIR/actionlint-$ACTIONLINT_VERSION"
  if [ ! -x "$dir/actionlint" ]; then
    log "[actionlint] Install actionlint $ACTIONLINT_VERSION (checksum verified)"
    bash scripts/ci/install_actionlint.sh "$ACTIONLINT_VERSION" "$ACTIONLINT_SHA256" "$dir"
  fi
  log "[actionlint] Lint .github/workflows"
  command -v shellcheck > /dev/null 2>&1 || echo "shellcheck not found: the run: blocks are not shell-checked"
  timeout 300 "$dir/actionlint" -color
}

job_docs() {
  env_dev
  local bin="$ENV_DIR/dev/bin"
  log "[docs] Ruff (lint and format of the diagram builders and the e2e scripts)"
  "$bin/ruff" check scripts
  "$bin/ruff" format --check scripts
  # The tests use fakes for AWS and the network (no boto3 or websockets call).
  log "[docs] Pytest (offline tests of the authenticated e2e driver)"
  timeout 900 "$bin/python" -m pytest scripts/e2e/tests/test_auth_e2e.py -q
}

# ---------------------------------------------------------------------------------------------------------------
# aws-ci.yml

job_python() {
  env_backend
  local bin="$ENV_DIR/backend/bin"
  (
    cd aws/src/calc_core
    log "[python] backend: ruff"
    "$bin/ruff" check ..
    "$bin/ruff" format --check ..
    log "[python] backend: mypy (strict)"
    timeout 600 "$bin/mypy"
    log "[python] backend: import-linter (hexagonal layers)"
    timeout 300 "$bin/lint-imports"
    # The APPSYNC_JS handler tests (and the identity check of the inline copies) run through Node; without it they
    # would skip, so its presence is checked here.
    log "[python] Node available for the APPSYNC_JS tests"
    node --version
    log "[python] backend: pytest (coverage >= 85 %)"
    timeout 900 "$bin/pytest"
  )
  (
    cd cli
    log "[python] cli: ruff"
    "$bin/ruff" check .
    "$bin/ruff" format --check .
    log "[python] cli: mypy (strict)"
    timeout 600 "$bin/mypy"
    log "[python] cli: pytest (coverage >= 85 %)"
    timeout 900 "$bin/pytest"
  )
}

# Offline checks of the templates. The policy scan (Checkov with the organization rules) is custom-rules-scan.yml.
job_cloudformation() {
  env_cfn
  local bin="$ENV_DIR/cfn/bin" template
  local templates=("$TEMPLATES/root.yaml")
  shopt -s nullglob
  templates+=("$TEMPLATES"/nested/*.yaml)
  shopt -u nullglob

  log "[cloudformation] cfn-lint"
  timeout 600 "$bin/cfn-lint" --regions us-east-2 -- "${templates[@]}"

  log "[cloudformation] SAM validate (lint, offline, dummy credentials)"
  for template in "${templates[@]}"; do
    AWS_DEFAULT_REGION=us-east-2 AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy \
      timeout 300 "$bin/sam" validate --lint --region us-east-2 --template-file "$template"
  done

  # Account ids and ARN values stay out of versioned files; the script holds the rules, the exclusions and its own
  # negative test.
  log "[cloudformation] No identifiers"
  bash scripts/ci/no_identifiers.sh
}

# Offline checks of the Terraform path. init downloads the pinned blocks and the provider; nothing reaches AWS.
job_terraform() {
  command -v terraform > /dev/null 2>&1 || fail "terraform not found (CI pins $TERRAFORM_VERSION)"
  command -v terragrunt > /dev/null 2>&1 || fail "terragrunt not found (CI pins $TERRAGRUNT_VERSION)"
  printf 'terraform: %s (CI pins %s)\n' "$(terraform version | head -n 1)" "$TERRAFORM_VERSION"
  printf 'terragrunt: %s (CI pins %s)\n' "$(terragrunt --version | head -n 1)" "$TERRAGRUNT_VERSION"

  log "[terraform] Format"
  terraform fmt -check -recursive "$TF_DIR"
  (cd "$TF_DIR/environments" && timeout 300 terragrunt hcl fmt --check)

  log "[terraform] Block sources pinned by tag and recorded commit"
  timeout 300 "$(find_python)" aws/scripts/block_pins.py

  log "[terraform] Outputs, inputs and required variables of the units match their components"
  timeout 300 "$(find_python)" aws/scripts/tf_wiring.py

  log "[terraform] An empty state bucket name stops the run"
  (
    cd "$TF_DIR/environments/dev/security"
    if TG_STATE_BUCKET="" timeout 300 terragrunt render > "$RUN_DIR/render.log" 2>&1; then
      fail "the configuration was accepted without a state bucket name"
    fi
    grep -q 'TG_STATE_BUCKET is empty' "$RUN_DIR/render.log" || fail "unexpected error without a state bucket name"
    TG_STATE_BUCKET=placeholder-state timeout 300 terragrunt render > /dev/null
  )

  local component name work
  for component in "$TF_DIR"/components/*/; do
    name="$(basename "$component")"
    work="$RUN_DIR/terraform/$name"
    mkdir -p "$work"
    # A clean copy, with the provider lock of the dev unit: the working tree stays untouched.
    tar -C "$component" --exclude=.terraform --exclude=.terraform.lock.hcl -cf - . | tar -C "$work" -xf -
    cp "$TF_DIR/environments/dev/$name/.terraform.lock.hcl" "$work/"
    log "[terraform] $name: init (no backend), validate, mocked tests"
    timeout 600 terraform -chdir="$work" init -backend=false -input=false -lockfile=readonly
    timeout 300 terraform -chdir="$work" validate
    timeout 600 terraform -chdir="$work" test
  done
}

job_scripts() {
  env_dev
  local bin="$ENV_DIR/dev/bin"
  cd aws/scripts
  log "[scripts] ruff (lint and format)"
  "$bin/ruff" check .
  "$bin/ruff" format --check .
  log "[scripts] mypy (strict)"
  timeout 600 "$bin/mypy" .
  log "[scripts] pytest (coverage >= 85 %)"
  timeout 900 "$bin/pytest"
}

# ---------------------------------------------------------------------------------------------------------------

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; }

main() {
  local jobs=() job name fn rc started logfile status
  local names=() statuses=() seconds=() failed=0
  for job in "$@"; do
    case "$job" in
      -h | --help)
        usage
        return 0
        ;;
    esac
    [[ " ${ALL_JOBS[*]} " == *" $job "* ]] || fail "Unknown job '$job' (${ALL_JOBS[*]})"
    jobs+=("$job")
  done
  [ "${#jobs[@]}" -gt 0 ] || jobs=("${ALL_JOBS[@]}")

  load_versions
  clean_environment
  RUN_DIR="$(mktemp -d)"
  trap 'rm -rf "$RUN_DIR"' EXIT

  for name in "${jobs[@]}"; do
    fn="job_${name}"
    logfile="$RUN_DIR/$name.log"
    log "JOB $name"
    started=$SECONDS
    set +e
    (
      set -euo pipefail
      "$fn"
    ) 2>&1 | tee "$logfile"
    rc=${PIPESTATUS[0]}
    set -e
    if [ "$rc" -ne 0 ]; then
      status="FAILED (exit $rc)"
      failed=$((failed + 1))
    else
      status="PASSED"
    fi
    names+=("$name")
    statuses+=("$status")
    seconds+=("$((SECONDS - started))")
  done

  printf '\n==> Result\n'
  local index
  for index in "${!names[@]}"; do
    printf '    %-14s %-30s %5ss\n' "${names[$index]}" "${statuses[$index]}" "${seconds[$index]}"
  done
  printf '    failed %d of %d\n' "$failed" "${#names[@]}"
  [ "$failed" -eq 0 ]
}

# Sourced (by the tests of the single checks) the script only defines its functions.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
