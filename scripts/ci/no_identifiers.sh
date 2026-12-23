#!/usr/bin/env bash
# No account ids and no ARN values that carry an account (or an S3 bucket ARN) in the versioned
# infrastructure, workflow, source, script and documentation files.
# Run from the repository root; no network, no AWS.
#
# Areas (all text files, binaries skipped, no extension filter): aws/cloudformation (templates, parameter
# files, samconfig.toml), aws/terraform, .github/workflows, docs, README.md, aws/src, aws/scripts, cli, scripts,
# .github/actions and .github/security-scan. Tool directories that are not versioned are never read.
#   id12  a 12-digit number not glued to digits or hex letters. Hex letters are not a boundary because
#         hashes hold long digit runs; a letter glued to the id (`acct123456789012`) is still caught
#         unless it is a-f.
#   arn   an `arn:<partition>:` value that carries a 12-digit account, or an S3 bucket ARN. The partition
#         is `aws`, `aws-*` or `${AWS::Partition}`. Patterns that contain the text `[0-9]{12}`
#         (AllowedPattern) are not values.
# Allowed by VALUE, anywhere: the family fake account ids as exact 12-digit tokens, also inside an ARN:
# 000000000000, 123456789012, 999999999999, 999988887777, 555555555555, 111122223333. Any other id fails.
# The exempt paths are the exact file scripts/ci/no_identifiers.sh (it holds the patterns) and, for the one
# value 000000000001 only, scripts/e2e/tests/test_three_consoles_offline.py (the last segment of a UUID).
# Every allowance is an anchored match on the `file:line:text` output line, never a substring of the line.
# Limits of a line grep: a value split over lines or built from pieces can pass.
# Exit code 2 (a missing area or any grep error) fails the step: it cannot pass by searching nothing.
set -euo pipefail

areas=(
  aws/cloudformation aws/terraform .github/workflows docs
  README.md aws/src aws/scripts cli scripts .github/actions .github/security-scan
)

# hits <allow-regex> <grep arguments...>: print matching lines that are not allowed; return 1 when any
# remain, 0 when clean; a grep error (exit code 2) ends the scan with 2.
hits() {
  local allow=$1 out rc=0
  shift
  out=$(grep -rnI --exclude-dir=.terraform --exclude-dir=.terragrunt-cache --exclude-dir=__pycache__ --exclude-dir=.pytest_cache \
    --exclude-dir=.venv --exclude-dir=node_modules --exclude-dir=.mypy_cache --exclude-dir=.ruff_cache \
    --exclude-dir=.aws-sam --exclude-dir='*.egg-info' "$@" 2>&1) || rc=$?
  if [ "$rc" -gt 1 ]; then echo "$out"; exit 2; fi
  out=$(printf '%s\n' "$out" | grep -vE -e '^$' -e "$allow" || true)
  if [ -n "$out" ]; then echo "$out"; return 1; fi
  return 0
}

scan() { # exit 1 when a reference is found, 0 when clean, 2 on a grep error such as a missing path
  local found=0 own='^scripts/ci/no_identifiers\.sh:[0-9]+:'
  local uuid='^scripts/e2e/tests/test_three_consoles_offline\.py:[0-9]+:000000000001$'
  local fake_ids='000000000000|123456789012|999999999999|999988887777|555555555555|111122223333'
  hits "$own|$uuid|:($fake_ids)\$" -oiP -e '(?<![0-9a-f])[0-9]{12}(?![0-9a-f])' "${areas[@]}" || found=1
  hits "$own|$uuid|:($fake_ids):\$" -oiE -e 'arn:(aws[a-z-]*|\$\{AWS::Partition\}):[a-z0-9-]*:[a-z0-9-]*:[0-9]{12}:' \
    -e 'arn:(aws[a-z-]*|\$\{AWS::Partition\}):s3:::[a-z0-9]' "${areas[@]}" || found=1
  exit "$found"
}

# expect_exit <wanted> <label>: run the scan in the current directory and require that exit code.
expect_exit() {
  local wanted=$1 label=$2 rc=0
  (scan >/dev/null 2>&1) || rc=$?
  if [ "$rc" -ne "$wanted" ]; then
    echo "::error::Negative test failed for $label (exit code $rc, wanted $wanted)"
    exit 1
  fi
}

make_case() { # make_case <dir>: an empty copy with every area present
  local dir=$1 area
  rm -rf "$dir"
  for area in "${areas[@]}"; do
    if [[ "$area" == *.md ]]; then
      mkdir -p "$dir" && : > "$dir/$area"
    else
      mkdir -p "$dir/$area"
    fi
  done
}

probe= # the scratch directory of the negative test, removed on every exit
negative_test() {
  local entry planted content fake
  probe=$(mktemp -d)
  trap 'rm -rf "$probe"' EXIT
  # planted file | content; each must be caught (exit 1) alone in an otherwise empty copy
  # shellcheck disable=SC2016 # the plants are literal template lines, nothing to expand
  local -a plants=(
    'aws/cloudformation/templates/x.yaml|Value: 210987654321'
    'aws/terraform/environments/dev/env.hcl|account = "210987654321"'
    'aws/cloudformation/parameters/x.json|{"Account": "210987654321"}'
    'aws/cloudformation/samconfig.toml|account = "210987654321"'
    '.github/workflows/x.yml|run: echo 210987654321'
    'docs/x.md|The account is 210987654321.'
    'docs/x.html|<p>210987654321</p>'
    'aws/cloudformation/templates/g.yaml|Value: acct210987654321'
    'aws/cloudformation/templates/x.template|Resource: arn:aws:iam::210987654321:role/x'
    '.github/workflows/y.yml|role: arn:aws-us-gov:sns:us-east-2:210987654321:t'
    'aws/cloudformation/templates/y.yaml|Resource: arn:aws:s3:::my-bucket'
    'aws/cloudformation/templates/p.yaml|Resource: !Sub "arn:${AWS::Partition}:s3:::bkt"'
    'aws/cloudformation/templates/q.yaml|Resource: !Sub "arn:${AWS::Partition}:iam::210987654321:role/x"'
    'aws/cloudformation/templates/r.yaml|Resource: arn:aws-cn:s3:::bkt'
    'docs/y.md|Role arn:aws:iam::210987654321:role/x'
    'docs/z.md|A fake id next to a real one: 123456789012 and 210987654321'
    'docs/w.md|Near miss of a fake id: 123456789013'
    'docs/sub/no_identifiers.sh|X=210987654321'
    'README.md|Account 210987654321'
    'aws/src/services/x.py|ACCOUNT = "210987654321"'
    'aws/scripts/tests/x.py|ROLE = "arn:aws:iam::210987654321:role/x"'
    'cli/calc_cli/x.py|ACCOUNT = "210987654321"'
    'scripts/x.py|ACCOUNT = "210987654321"'
    'scripts/e2e/tests/test_three_consoles_offline.py|ACCOUNT = "210987654321"'
    'docs/test_three_consoles_offline.py|tx = "3f0c1a2b-0000-4000-8000-000000000001"'
    '.github/actions/x/action.yml|account: 210987654321'
    '.github/security-scan/x.yml|account: 210987654321'
  )
  for entry in "${plants[@]}"; do
    planted=${entry%%|*}
    content=${entry#*|}
    make_case "$probe/case"
    mkdir -p "$probe/case/docs/sub"
    mkdir -p "$(dirname "$probe/case/$planted")"
    printf '%s\n' "$content" > "$probe/case/$planted"
    (cd "$probe/case" && expect_exit 1 "$planted")
  done
  # allowed or excluded content must stay clean (exit 0)
  make_case "$probe/case"
  mkdir -p "$probe/case/scripts/ci"
  printf '%s\n' 'AllowedPattern: "^arn:aws:acm:us-east-1:[0-9]{12}:certificate/x$"' \
    > "$probe/case/aws/cloudformation/ok.yaml"
  printf '%s\n' '"zh:2f07ab356718267299e10b6072472ded29d82753883027bf43bcd687ac72feb2",' > "$probe/case/docs/hash.txt"
  printf '%s\n' 'X=210987654321' > "$probe/case/scripts/ci/no_identifiers.sh"
  mkdir -p "$probe/case/aws/terraform/.terragrunt-cache"
  printf '%s\n' 'X=210987654321' > "$probe/case/aws/terraform/.terragrunt-cache/backend.tf"
  mkdir -p "$probe/case/scripts/e2e/tests"
  printf '%s\n' 'tx = "3f0c1a2b-0000-4000-8000-000000000001"' \
    > "$probe/case/scripts/e2e/tests/test_three_consoles_offline.py"
  for fake in 000000000000 123456789012 999999999999 999988887777 555555555555 111122223333; do
    printf '%s\n' "ID=$fake" "A=arn:aws:iam::$fake:role/x" >> "$probe/case/docs/ok_fake.md"
    printf '%s\n' "id: \"$fake\"" >> "$probe/case/.github/workflows/ok_fake.yml"
  done
  (cd "$probe/case" && expect_exit 0 "allowed and excluded content")
  # an empty directory has no area at all: the scan must fail with exit code 2
  rm -rf "$probe/case"
  mkdir -p "$probe/case"
  (cd "$probe/case" && expect_exit 2 "missing paths")
}

negative_test
rc=0
(scan) || rc=$?
if [ "$rc" -eq 2 ]; then
  echo "::error::The identifier scan failed (missing path or grep error)"
  exit 1
elif [ "$rc" -ne 0 ]; then
  echo "::error::Account id or ARN value found (see the lines above)"
  exit 1
fi
echo "No account id or ARN value in ${areas[*]}"
