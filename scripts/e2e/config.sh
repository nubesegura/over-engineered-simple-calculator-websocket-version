#!/usr/bin/env bash
# Preconditions of the end-to-end test of the calc CLI against a deployed stack (dev or prod). READ ONLY.
#
# Usage:   bash scripts/e2e/config.sh [dev|prod]     (default: the E2E_ENV variable, else dev)
# Output:  KEY=VALUE lines on stdout (progress and errors on stderr):
#            account=********1234            masked caller account (last 4 digits only)
#            stack=UPDATE_COMPLETE           status of stk-useast2-oecalc-ws-<env> in us-east-2
#            graphql_host=<id>.appsync-api.us-east-2.amazonaws.com
#            graphql_without_token=401       HTTP status of an unauthenticated POST (must be 401)
#            function=Active python3.14 arm64
#            alarm=OK|ALARM|INSUFFICIENT_DATA
#            test_users_file=present|missing .secrets/test-users-<env>.json (never read here)
#            calc_cli=importable|missing     python -c "import calc_cli"
# Exit:    0 ready, 1 tool or credential problem, 4 the stack is not deployed, 5 something is incomplete.
#
# Needs the AWS CLI v2 and the profile tf-local-admin-<env> (override with E2E_AWS_PROFILE). Calls only
# sts get-caller-identity, cloudformation describe-stacks, lambda get-function, cloudwatch describe-alarms and one
# unauthenticated curl. It never prints the account id (12-digit numbers in errors are masked).
set -euo pipefail

readonly REGION="us-east-2"
ENVIRONMENT="${E2E_ENV:-dev}"
PROFILE="" STACK="" FUNCTION="" ALARM="" USERS_FILE=""

mask() { sed -E 's/[0-9]{12}/************/g'; }
say() { printf '%s\n' "$*" >&2; }
fail() { # exit-code message
  local code="$1"
  shift
  say "ERROR: $*"
  exit "${code}"
}

output() { # key
  aws cloudformation describe-stacks --profile "${PROFILE}" --region "${REGION}" --stack-name "${STACK}" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue | [0]" --output text
}

select_environment() { # env
  case "$1" in
    dev | prod) ENVIRONMENT="$1" ;;
    *) fail 1 "the environment must be dev or prod, not '$1'" ;;
  esac
  PROFILE="${E2E_AWS_PROFILE:-tf-local-admin-${ENVIRONMENT}}"
  STACK="stk-useast2-oecalc-ws-${ENVIRONMENT}"
  FUNCTION="fnc-useast2-oecalc-ws-calculate-${ENVIRONMENT}"
  ALARM="alrm-useast2-oecalc-ws-calculate-errors-${ENVIRONMENT}"
  USERS_FILE=".secrets/test-users-${ENVIRONMENT}.json"
}

main() {
  [[ $# -le 1 ]] || fail 1 "usage: bash scripts/e2e/config.sh [dev|prod]"
  select_environment "${1:-${ENVIRONMENT}}"
  command -v aws >/dev/null 2>&1 || fail 1 "the AWS CLI is not installed or not on the PATH"
  command -v curl >/dev/null 2>&1 || fail 1 "curl is not installed or not on the PATH"

  local account
  account="$(aws sts get-caller-identity --profile "${PROFILE}" --query Account --output text 2>&1)" ||
    fail 1 "the AWS profile ${PROFILE} does not work: $(mask <<<"${account:0:300}")"
  [[ "${account}" =~ ^[0-9]{12}$ ]] || fail 1 "unexpected answer from sts get-caller-identity"
  say "profile ${PROFILE}, account ********${account: -4}, region ${REGION}, stack ${STACK}"
  printf 'account=********%s\n' "${account: -4}"

  local status
  if ! status="$(aws cloudformation describe-stacks --profile "${PROFILE}" --region "${REGION}" \
    --stack-name "${STACK}" --query 'Stacks[0].StackStatus' --output text 2>&1)"; then
    [[ "${status}" == *"does not exist"* ]] && fail 4 "the stack ${STACK} is not deployed"
    fail 1 "cannot describe ${STACK}: $(mask <<<"${status:0:300}")"
  fi
  printf 'stack=%s\n' "${status}"
  [[ "${status}" == "CREATE_COMPLETE" || "${status}" == "UPDATE_COMPLETE" ]] ||
    fail 5 "the stack ${STACK} is ${status}"

  local url host code
  url="$(output GraphQlUrl)"
  host="${url#https://}"
  printf 'graphql_host=%s\n' "${host%%/*}"
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 -X POST "${url}" \
    -H 'Content-Type: application/json' -d '{"query":"{ __typename }"}' || true)"
  printf 'graphql_without_token=%s\n' "${code}"
  [[ "${code}" == "401" ]] || fail 5 "an unauthenticated POST answered ${code}, expected 401"

  local function_state alarm_state
  function_state="$(aws lambda get-function --profile "${PROFILE}" --region "${REGION}" --function-name "${FUNCTION}" \
    --query 'Configuration.[State,Runtime,Architectures[0]]' --output text | tr '\t' ' ')"
  printf 'function=%s\n' "${function_state}"
  [[ "${function_state}" == "Active python3.14 arm64" ]] || fail 5 "unexpected function state: ${function_state}"
  alarm_state="$(aws cloudwatch describe-alarms --profile "${PROFILE}" --region "${REGION}" --alarm-names "${ALARM}" \
    --query 'MetricAlarms[0].StateValue' --output text)"
  printf 'alarm=%s\n' "${alarm_state}"

  if [[ -f "${USERS_FILE}" ]]; then printf 'test_users_file=present\n'; else printf 'test_users_file=missing\n'; fi
  if python -c "import calc_cli" >/dev/null 2>&1; then printf 'calc_cli=importable\n'; else
    printf 'calc_cli=missing\n'
    fail 5 "calc_cli is not installed: pip install -e aws/src/calc_core -e cli"
  fi
  [[ -f "${USERS_FILE}" ]] || fail 5 "${USERS_FILE} is missing: create the test users first"
  say "the deployment is present and ready for the end-to-end test"
}

main "$@"
