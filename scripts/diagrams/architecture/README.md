# Architecture scenarios page generator

Sources of `docs/architecture-scenarios.html`, the offline page that animates what `template.yaml` builds: the
WebSocket session, GraphQL compute and history, the live monitor, rejected requests, internal failures, retries and
reconnects, operations by hand, the deployment, and the stacks with a table of every resource of the template.

| File | What it holds |
|---|---|
| `layout.py` | Canvas size, the shared zones (workstations and GitHub, AWS account, "Not in this repository") and the slots where nodes may sit. |
| `scenes.py` | Nodes, edges and steps of scenes 1 to 8. Each node and edge belongs to one scene; the build hides the others. |
| `stacks.py` | Stacks scene (nodes, edges, steps) and the purpose of every resource of `template.yaml`, with the node that shows it. |
| `icons/` | Official AWS Architecture Icons (release 07312025), copied byte for byte from the icon registry; file name = registry key or alias. Never edit, recolour or crop them. |
| `engine.html` | The scenario animation engine (layout, playback, themes, resource table). Vendored as is; the data is injected. |
| `build.py` | Checks the data against `template.yaml` and `samconfig.toml`, and writes the page. |

## Regenerate

From the repository root, with PyYAML installed (CI gets it with moto):

```bash
python scripts/diagrams/architecture/build.py          # writes docs/architecture-scenarios.html
python scripts/diagrams/architecture/build.py --check  # exit 1 if the committed page differs from what the sources give
```

The output is deterministic. The build fails (and writes nothing) when a template resource has no row in `stacks.py`
(or a row names a resource that no longer exists), when a resource type has no icon, when the stack names of the
Stacks scene differ from `samconfig.toml`, when a step names a node or edge of another scene, when a scene passes 14
nodes or 9 steps, when a box text does not fit, when an icon file is missing or unused, or when the data holds a
12-digit number, an e-mail address or an ARN with an account. `tests/unit/test_architecture_page.py` runs `--check` in CI.

## When to update

- A resource added, removed or renamed in `template.yaml`: the build fails until `stacks.py` describes it.
- A change in `src/backend/services/`, `src/cli/`, `graphql/`, `appsync/events/` or the
  workflows: read the changed code and update the captions in `scenes.py`. The build cannot check prose.
- Set `AS_OF` in `build.py`, run the build, look at the changed scenes (light and dark), commit sources and page together.

## Rules for the data

- Draw only what the code says. What is not created here (the deployment role, the SAM CLI bucket) sits in the zone
  "Not in this repository".
- Plain English; at most two or three sentences per step; one idea per step.
- No account ids, e-mail addresses, ARNs with account numbers or secret values: use `<env>`, `<api-id>` placeholders.
- New icon: `python <diagram-standards skill>/scripts/icons.py path <key> --cloud aws`, copy that file to
  `icons/<key>.svg`. The CLIs and GitHub have no official AWS icon: generic AWS icons are used and named in the boxes.
