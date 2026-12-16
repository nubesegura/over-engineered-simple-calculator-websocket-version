# Workflow pipeline page generator

Sources of `docs/workflows-flow-animation.html`, the offline page that shows every GitHub Actions workflow of this
repository as release pipelines (jobs, steps and every scenario the YAML supports: pull request, push, manual deploy,
destroy, failures).

| File | What it holds |
|---|---|
| `stages.py` | The workflow files (role, triggers) and the stages: one stage is one job, or a part of a long job, with its tasks. Each task names the YAML steps it covers. |
| `scenarios.py` | The scenarios: trigger, which stages run, in which order (`after`), and how each ends (`outcome`, `failAt`, `skip`). |
| `engine.html` | The page engine (layout, playback, themes). Vendored as is; the data is injected, the engine is never edited by hand. |
| `build.py` | Checks the data against the real `.github/workflows/*.yml` and writes the page with the YAML line of every step. |

## Regenerate

From the repository root, with PyYAML installed (CI gets it with moto):

```bash
python scripts/diagrams/workflows/build.py          # writes docs/workflows-flow-animation.html
python scripts/diagrams/workflows/build.py --check  # exit 1 if the committed page differs from what the sources give
```

The output is deterministic. The build fails (and writes nothing) when a stage names a job or step that does not
exist, when a YAML step is not covered by any task, or when a scenario is inconsistent.
`tests/unit/test_workflows_page.py` runs `--check` in CI.

## When to update

After any change in `.github/workflows/` or in a script those workflows call (`scripts/smoke_events_realtime.py`):
edit `stages.py` and `scenarios.py`, set `asOf` in `scenarios.py`, run the build, open the page and look at the
changed scenarios, then commit the sources and the page together. A change that only moves YAML lines still changes
the page (line numbers). A changed `if`, input or script behaviour is not detected: read the diff.

`custom-rules-scan.yml` runs the rules tool of the private custom Checkov rules repository at the commit
pinned in its `RULES_COMMIT`. Its steps are local and checked like the others, but what the tool does is not: when
`RULES_COMMIT` moves, read the rules repository at the new commit and update the tasks of `cr_scan` and the scenarios.

## Rules for the data

- Plain English, no account ids, e-mail addresses, secret values or personal names (the build rejects 12-digit numbers
  and e-mail addresses).
- Stage name at most 28 characters, task label at most 34 (shorter when it is cut on screen), at most 9 tasks per stage.
- `after` follows the real `needs`; parallel stages use different lanes.
- Failure scenarios are deduced from the YAML, not observed. Draw a GitHub environment approval only where the YAML or
  the documentation says one may exist (deploy-prod.yml mentions optional reviewers of the prod environment).
