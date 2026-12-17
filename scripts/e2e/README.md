# End-to-end test of the calc CLI (dev and prod)

A scripted end-to-end driver with screen recording. It runs a scripted session of the real `calc` CLI against a
deployed stack (us-east-2) in a visible console window while the screen is recorded, then collects the CloudWatch logs
of the run. It is run by hand from a terminal; no CI job uses it.

Scope: the CLI drivers below need the stack's own Cognito pool, so they run against prod and against a dev stack in `own` mode. Dev on the
shared pool is covered by `ws_shared_smoke.py` (last section); the three-console run against it is future work.

## Environment

Every script takes `--env dev|prod` (or the variable `E2E_ENV`; default `dev`). Do not run the console scenarios against dev while dev uses the shared pool: they create users in the webpage shared pool, and a guard is future work. The environment selects the defaults:

| Value | dev | prod |
|---|---|---|
| Stack (`--stack`) | `stk-useast2-oecalc-ws-dev` | `stk-useast2-oecalc-ws-prod` |
| AWS profile (`--profile`, `E2E_AWS_PROFILE` for `config.sh`) | `tf-local-admin-dev` | `tf-local-admin-prod` |
| Test users file (`--secrets-file`) | `.secrets/test-users-dev.json` | `.secrets/test-users-prod.json` |
| Resource names | `<acronym>-useast2-oecalc-ws-<name>-dev` | `<acronym>-useast2-oecalc-ws-<name>-prod` |

`bash scripts/e2e/config.sh [dev|prod]` checks the preconditions of one environment (the argument wins over `E2E_ENV`).
Run every command of a session with the same environment.

## Parallel mode: two consoles at the same time

`cli_driver.py --user 1 --window left` and `--user 2 --window right`, started together with the same `--start-at`, each
in its own `conhost.exe` window and run folder (`console-1/`, `console-2/`). 16 steps per user with its own operations
(user 1: `10 / 2`, `7 + 3.5`, `6 * 7`, `1 - 4`, `8 / 0`; user 2: `9 / 4`, `2 + 2.5`, `5 * 5`, `3 - 10`, `4 / 0`): sign-in,
operations, business error, invalid input, idempotent retry and conflict, `history --since` with no row of the other
user while both write, `history --last 3`, logout and refusal after logout. `collect_logs.py` merges both consoles.

## Three-console mode (live operations): user 1, user 2 and the monitor

Three `conhost.exe` windows side by side (each a third of the screen width: user 1 left, user 2 center, monitor right):

| Console | Command | Run folder |
|---|---|---|
| monitor | `ops_driver.py --window right --max-seconds 150 --ready-file <run>/ready.flag` | `console-ops/` |
| user 1 | `cli_driver.py --mode session --user 1 --window left --wait-file <run>/ready.flag` | `console-1/` |
| user 2 | `cli_driver.py --mode session --user 2 --window center --wait-file <run>/ready.flag` | `console-2/` |

How the monitor-first start works: the monitor starts first, configures, signs in as `test-ops@example.com` and runs the
real `calc-ops watch --max-seconds N`. When it prints `Watching /ops/*` it creates the ready file. The two user drivers
are launched at the same time but wait for that file (`--wait-file`, up to 240 s, polled every 0.2 s), so both begin
within a fraction of a second after the monitor is subscribed and no `connected` line is missed. `--max-seconds` counts
from that moment: it must cover the longest user run (about 60 s) plus the 10 s allowed for late events; the default 150
leaves margin. (`--start-at <epoch seconds>` still works for the user drivers when no monitor is used.)

User console (`--mode session`, 6 steps): configure, sign in, read the identity from the token (only the first 8
characters of the sub are kept, never shown), then the real `calc session` with lines typed by the driver (`> 10 / 2`
and so on, random pause between them): five operations of that user (user 1: `10 / 2`, `7 + 3.5`, `6 * 7`, `1 - 4`,
`8 / 0`; user 2: `9 / 4`, `2 + 2.5`, `5 * 5`, `3 - 10`, `4 / 0`), the invalid input `abc` (local parse error, nothing
sent) and `exit`. Checks: `Connected`, each result or `DIVIDE_BY_ZERO` with a txId, exit 0; `history --since` lists the five
operations and none of the other user; logout. `results.json` holds `operations` (expression, txId, time the txId was
printed in UTC ms) and `sub_prefix`.

Monitor console (3 steps): configure, sign in, `calc-ops watch`. Its output goes to the screen line by line as the app
prints it; `results.json` holds `events` (every operation and session line with its arrival time in UTC ms).

Launch (PowerShell, from the repository root; `<run>` is the run folder, for example
`e2e-runs/<UTC date>-<UTC time>`):

```powershell
$run = '<run>'; New-Item -ItemType Directory -Force $run | Out-Null; $ready = "$run/ready.flag"
$ops = Start-Process conhost.exe -ArgumentList 'python','scripts/e2e/ops_driver.py','--run-dir',"$run/console-ops",'--window','right','--max-seconds','150','--ready-file',$ready -PassThru
$a = Start-Process conhost.exe -ArgumentList 'python','scripts/e2e/cli_driver.py','--mode','session','--run-dir',"$run/console-1",'--user','1','--window','left','--wait-file',$ready -PassThru
$b = Start-Process conhost.exe -ArgumentList 'python','scripts/e2e/cli_driver.py','--mode','session','--run-dir',"$run/console-2",'--user','2','--window','center','--wait-file',$ready -PassThru
$ops.WaitForExit(); $a.WaitForExit(); $b.WaitForExit(); 'consoles finished'
```

Afterwards: `python scripts/e2e/verify_three_consoles.py --run-dir <run>` (exit 0 pass, 1 fail; writes `verify.json`: every
user txId in a monitor line with the right 8-character user and transport `websocket`, one connected and one
disconnected line per user, no operation printed twice, missing txIds named, latency p95 under 3 s) and
`python scripts/e2e/collect_logs.py --run-dir <run>` (merges `console-1`, `console-2` and `console-ops`; reads, besides the
calculate function and AppSync, the ws-handler, ws-authorizer and ops-publisher functions and the API Gateway access
log group; session txIds are looked for in the ws-handler logs; no password or JWT may appear in any of them).

Offline checks (no AWS): `python -m pytest scripts/e2e/tests -q` (needs `calc_cli` installed).

## Single-console scenario (`--user both`, 20 steps)

| Steps | What is checked |
|---|---|
| 01-04 | `configure` from the stack outputs; `history` before login is refused (exit 1); `login` as test user 1; `whoami` |
| 05-10 | `10 / 2`, `7 + 3.5`, `6 * 7`, `1 - 4` (exit 0); `8 / 0` gives `DIVIDE_BY_ZERO` (exit 2); `abc` rejected locally (exit 1) |
| 11-12 | retry with the same `--tx-id` returns the same result and adds no row; same txId with another payload is a conflict |
| 13-14 | `history --since <start>` lists every calculation once; `history --last 3` is newest first |
| 15-18 | logout, login as test user 2, user 2 does not see user 1's history, user 2 computes |
| 19-20 | logout; `compute` after logout is refused |

The driver runs the real application (`calc_cli.calc_app.create_app`) against the real Cognito and AppSync. Only the
email and password prompts are answered from `.secrets/test-users-<env>.json` (the screen shows `********`) and `~/.calc` is
replaced by a temporary folder deleted at the end, so the owner's own configuration is not touched.

## Prerequisites

- The stack is deployed: `bash scripts/e2e/config.sh <env>` ends with exit 0.
- The two test users exist in the user pool of the environment (the file `.secrets/test-users-<env>.json` holds their passwords).
- `pip install -e aws/src/calc_core -e cli`; ffmpeg and ffprobe on the PATH; AWS CLI v2 with the profile of the environment.

## How to start it

Run the launch snippet of the three-console mode (or the drivers one by one), then `verify_three_consoles.py`,
`collect_logs.py` and the recorder, always with the same `--env`.

## Outputs

`e2e-runs/<UTC date>-<UTC time>/` (keep it out of version control): `run.log` (one line per action, secret guard),
`transcript.txt` (what the console showed), `results.json`, `screen.mp4`, `logs/lambda-calculate.jsonl`,
`logs/appsync.jsonl` (and, in three-console mode, `logs/lambda-ws-*.jsonl`, `logs/lambda-ops-publisher.jsonl`, `logs/apigateway-ws-access.jsonl`, `verify.json`), `logs/summary.json` (txIds found in the function logs, ERROR lines, secrets found, alarm state).

## Cost and data

Each parallel run stores 10 calculation rows (5 per user); a single-console run stores 7 of the test users in the table of the environment and some idempotency records (24 h TTL). The
calls cost fractions of a cent.

## Recording

`recorder.py` records only the primary monitor by default (where the consoles open), in physical pixels and without an
ffmpeg window; `--area all` records the whole virtual desktop and `--area WxH+X+Y` one rectangle. Before the consoles
open and after they close, the video shows the desktop of the primary monitor: keep personal data off that screen.

## Shared-pool WebSocket smoke (`ws_shared_smoke.py`, dev only)

Signs in the webpage test user (`test-user-1@example.com`) with the webpage app client (USER_PASSWORD_AUTH; the client
secret is read at run time from the Secrets Manager secret named by `--secret-id`, with the owner's profile), opens the
WebSocket with the ID token in the `token` query parameter, sends one `calculate` with a fresh txId and expects a
`result`, repeats the same txId and expects the identical result, and checks that a token of another app client of the
pool (`--other-client-id`) is refused with 401 or 403. It refuses to run against prod. The password comes from the
`WS_SMOKE_PASSWORD` variable or a hidden prompt; tokens, secret, password and the URL with the token are never printed.

```bash
python scripts/e2e/ws_shared_smoke.py --client-id <webpage client> --other-client-id <other client> --secret-id <secret name>
```

Optional: `--ws-url` (default: the `WebSocketUrl` output of the dev stack), `--profile`, `--secret-key` (JSON field of the
secret, default `clientSecret`), `--username`. Exit 0 when every check passed. Offline tests:
`python -m pytest scripts/e2e/tests -q`.

`--use-custom-url` (instead of `--ws-url`) reads the `WebSocketCustomUrl` output of the dev stack (`wss://wss.<web domain>`).
The URL is validated by `custom_url.py` before the secret is read. `--use-custom-url` accepts only a plain `wss://wss.<domain>` output (no userinfo, port, query,
fragment, trailing dot or `.amazonaws.com` host) and validates it before the secret is read.

## Authenticated driver (`auth_e2e.py`, dev only, requirement 17.3)

Reads the stack outputs, creates a temporary user in the shared pool (random password, `admin-set-user-password
--permanent`, deleted in a `finally`) and signs in with the public client. Checks: one calculation over GraphQL, `history`
and an idempotent repeat; one calculation and a repeat over the WebSocket; the access token refused by both APIs (N5); the
`/ops/operations` subscription refused for a user outside the operators group (N8); ops-publisher log evidence (lines
present, no `ERROR` level); when the group exists, the user joins it and receives the event of a WebSocket calculation;
a synthetic alarm state change that returns to OK (`--skip-alarm` leaves the alarm alone; the owner confirms the e-mail);
WebSocket access log lines for connect, message and disconnect, or a `RECORD` line when none arrive (criterion 8.4).

```bash
cp scripts/e2e/.env.example scripts/e2e/.env   # optional, local only
python scripts/e2e/auth_e2e.py [--profile NAME] [--stack NAME] [--ops-group NAME] [--skip-alarm]
```

Needs `pip install boto3 websockets` (the versions pinned for the CLI). Output lines are `PASS`, `FAIL`, `SKIP` or `RECORD`;
no token, password, user name or identifier is printed (failures show the exception type and the AWS error code only).
Exit 0 when nothing failed, 1 on a failure, 2 on a refusal (any environment but dev). A failed cleanup is a `FAIL` line:
delete the user `e2e-*@example.com` by hand. Offline tests: `python -m pytest scripts/e2e/tests/test_auth_e2e.py -q`. The `docs` job of `ci.yml` runs them.
Modules: `auth_e2e.py` (orchestration, CLI), `auth_e2e_checks.py` (the checks), `auth_e2e_config.py` (defaults, `.env`),
`auth_e2e_aws.py` (AWS helpers), `auth_e2e_net.py` (HTTPS and WebSocket adapters).
