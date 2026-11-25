# Agent_detect workflow

The workflow combines a local Python orchestrator, Codex CLI calls and isolated execution of generated tests against a selected local Git checkout. It does not include upstream target repositories or target-specific test environments.

## Setup

From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r security-research/workflow/requirements.txt
```

Install and authenticate Codex CLI separately. Clone a supported target into the path listed in `config/projects.yaml`. Install that target's own test dependencies and set its runner environment variable if its test executable is not on `PATH`.

## Commands

```sh
./agent-detect init --project langflow --constraint D1,D2,D3,D4,D5,D6 \
  --question "Inspect authorization boundaries across the agent lifecycle"
./agent-detect run security-research/runs/<run-id>
./agent-detect status security-research/runs/<run-id>
./agent-detect resume security-research/runs/<run-id>
./agent-detect rebuild security-research/runs/<run-id>
```

Use `./agent-detect --help` and `./agent-detect init --help` for all options. `init` rejects missing or non-Git targets. The target repository must remain at the same commit and working tree state during the run. Test profiles use fixed runner arguments from `config/projects.yaml`; generated tests and outputs are written under `security-research/runs/`.

Constraint strategies live in `constraints/`; editable Codex phase prompts live in `prompts/`. Run output contains source analysis, test plans, immutable attempt snapshots, logs, semantic review, reports and resumable checkpoints. Do not commit run output by default: it can contain target source references and local evidence.

Independent post-confirmation review is handled by the optional `confirmed-vulnerability-review` Codex Skill. Its lower-level CLI is `security-research/workflow/scripts/batch_review.py`; see the Skill instructions before starting that review.

## Target checkouts

`config/projects.yaml` currently maps these names to local directories and upstream repositories:

| Project | Local checkout | Upstream repository |
|---|---|---|
| `langflow` | `targets/langflow` | `langflow-ai/langflow` |
| `n8n` | `targets/n8n` | `n8n-io/n8n` |
| `dify` | `targets/dify` | `langgenius/dify` |
| `flowise` | `targets/flowise` | `FlowiseAI/Flowise` |
| `openclaw` | `targets/openclaw` | `openclaw/openclaw` |
| `autogpt` | `targets/autogpt` | `Significant-Gravitas/AutoGPT` |

Clone only the target you intend to examine. For repeatable work, check out and record a specific commit and install that project's documented development/test dependencies.
