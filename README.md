# Agent_detect CLI

Constraint driven security research workflow for local Agent software repositories. The CLI keeps analysis runs, generated tests, evidence and reports in this repository, while each target project remains a separate Git checkout.

## Requirements

- Python 3.11 or newer
- PyYAML (installed from `security-research/workflow/requirements.txt`)
- Codex CLI installed and authenticated for model driven research
- A local Git checkout of the target project, with that project's test dependencies installed

## Install

```sh
git clone <your-Agent_detect_cli-repository-url>
cd Agent_detect_cli
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r security-research/workflow/requirements.txt
```

The research targets are deliberately not vendored. Clone only the project you plan to analyze into the matching ignored directory. For example:

```sh
git clone https://github.com/langflow-ai/langflow.git targets/langflow
```

The supported project names, upstream repositories, expected checkout paths and test runners are in [`projects.yaml`](security-research/workflow/config/projects.yaml). Use a checkout that you are authorized to inspect and test. The workflow records its exact Git commit and working tree state and stops if they drift during a run.

If a target's test runner is not on `PATH`, set its runner variable from `projects.yaml` (for example `AGENT_HUNT_LANGFLOW_PYTHON` or `AGENT_HUNT_N8N_PNPM`). Target test dependencies are separate from the CLI's PyYAML dependency.

## Run

```sh
./agent-detect --help
./agent-detect init \
  --project langflow \
  --constraint D1,D2,D3,D4,D5,D6 \
  --question "Inspect authorization boundaries across the agent lifecycle"
```

`init` prints a run directory under `security-research/runs/`. Use that path with the following commands:

```sh
./agent-detect run security-research/runs/<run-id>
./agent-detect status security-research/runs/<run-id>
./agent-detect resume security-research/runs/<run-id>
./agent-detect rebuild security-research/runs/<run-id>
```

For Codex Skill guided operation, the repository includes `agent-vulnerability-hunt`, `confirmed-vulnerability-review`, and `security-property-hunt` under `.agents/skills/`. The Python CLI can also be used directly without invoking a Skill.

See [`security-research/workflow/README.md`](security-research/workflow/README.md) for constraints, budgets, runner setup, review steps and artifact behavior.

## Dataset evaluation with the native engine

Run the unique repository/revision matrix through the original `engine.py` workflow. The detector
reads `detection_inputs.jsonl` only to select repository and revision; it does not read ground truth.
Each version runs merged F1 and F4 constraints (up to five rounds each). Their dataset scopes
absorb F2, F3, F5 and F7; F6 checks remain covered where they affect authorization or approved
actions. A candidate is confirmed only when source evidence supports a defect and its local PoC
triggers it; paired authorization controls and E2E service validation are not required. To omit
previously executed repository versions, pass `--exclude-identities-file <json>`:

```sh
python3 security-research/workflow/scripts/engine.py dataset-batch \
  --dataset security-research/dataset/f1_f4_core_45 \
  --output security-research/dataset-runs/engine-f1-f4-core-45
```

Use locally prepared Docker images with network disabled. If an image is unavailable, macOS may run
tests in its local network sandbox; elsewhere the engine preserves source analysis and records the
job as environment-limited. To run the independent ground-truth matcher, wait for the batch index to
be frozen, then run:

```sh
python3 security-research/workflow/scripts/engine.py dataset-evaluate \
  --dataset security-research/dataset/f1_f4_core_45 \
  --batch-index security-research/dataset-runs/engine-f1-f4-core-45/batch-index.json \
  --output security-research/dataset-runs/engine-f1-f4-core-45/evaluation
```

Detection Codex calls disable MCP, browser/search and plugin tools, use a read-only workspace with
outbound shell networking disabled, and are instructed not to fetch remote data. Container PoCs
run with Docker `--network none`; macOS local PoCs use the OS network sandbox. Codex still contacts
its configured model service to submit prompts and receive responses.

## Repository contents

- `security-research/workflow/scripts/`: runnable Python CLI and its support modules
- `security-research/workflow/config/`, `constraints/`, `prompts/`: runtime configuration and prompt templates
- `security-research/workflow/tests/`: workflow test sources
- `.agents/skills/`: optional Codex workflows
- `targets/`: ignored location for local upstream checkouts
- `security-research/runs/`: ignored location for generated research output
