# F1/F4 Core Detection Subset (45 cases)

从原 82 条正例中构造的 45 条核心检测子集。F1 与 F4 各 10 条；F2、F3、F5、F6、F7 各 5 条。

## 文件

- `detection_inputs.jsonl`：检测输入，沿用原四字段 schema。
- `detection_ground_truth.jsonl`：标签与说明，沿用原六字段 schema。

## 选择规则

优先选择同一项目和同一仓库版本可覆盖多个家族或多个案例的记录，以便比较同一代码基线上的检测结果；项目数限制在 15 个以内。F4 的 10 条案例全部纳入，F1 选 10 条，其余家族各选 5 条。所有 `example_id` 沿用不含漏洞编号的 opaque ID。

| Family | 案例数 | 涉及项目数 |
|---|---:|---:|
| F1 | 10 | 7 |
| F2 | 5 | 4 |
| F3 | 5 | 3 |
| F4 | 10 | 7 |
| F5 | 5 | 4 |
| F6 | 5 | 3 |
| F7 | 5 | 4 |
| **总计** | **45** | **14 个不同项目** |

按 `(repository, revision)` 组合去重，共 **31 种仓库版本**；其中 **11 种仓库版本**各对应多条案例。

不同家族可能来自同一项目或同一仓库版本，因此各行项目数不可相加。本子集全为漏洞版本，适合做正例 recall 校准；不能单独评估误报率或 precision。

## Container and source preparation

The container plan has been revised: one official project image is selected per project, while each exact vulnerable repository revision is exported separately and mounted read-only. The image is an execution environment; its bundled source is not treated as the dataset source. See [`container_prep/README.md`](container_prep/README.md) for the image plan and per-revision source manifest.

This replaces the earlier instruction below to prepare one image per repository revision. The runner now uses the exact host source checkout as its scan input and mounts it at `/workspace/source` read-only inside the project image for PoC execution.

## Evaluation runner

Use the dedicated runner rather than `agent-detect init/run`: the standard workflow expects a
local Git checkout and project test runner. This runner groups rows by `(repository, revision)`,
does not use ground-truth family to select constraints, and withholds ground-truth labels,
locations, and descriptions from the detector prompt. For every version it runs F1, F2, F3, F4, F6, and F7; F5
is excluded. It scans the exact source revision from the
host checkout and bind-mounts that checkout read-only inside the project image. PoCs run inside the
image container with Docker networking disabled. A finding is emitted only when its PoC exits successfully, prints
`AGENT_DETECT_POC_TRIGGERED`, and a second offline Codex review determines that the output
demonstrates the claimed behavior rather than simply echoing the marker.

The plan supplies images for eight projects. Projects without an image, including standalone
frameworks and Pipeboard, and projects whose planned image is not present locally automatically
use their exact local source export. Local PoCs run under
`sandbox-exec` on macOS or `bwrap --unshare-net` on Linux; the runner refuses to execute locally if
that network-denying sandbox is unavailable. This supports all 45 rows when the source exports and
required local dependencies are present. Image-backed execution still requires a Linux image with
`sh` and runs with Docker networking disabled. `--skip-unmapped-projects` remains available for a
subset-only run, but is no longer needed for default coverage.

To use an existing local checkout instead of the prepared export for a row, add a `source_dir`
field to that version's entry in `source_mount_manifest.jsonl`. Absolute paths are accepted; a
relative path is resolved from the manifest directory. The source is used read-only, so the PoC
must put temporary files in `$TMPDIR`.

```json
{
  "images": [
    {
      "repository": "openclaw/openclaw",
      "image": "ghcr.io/openclaw/openclaw:2026.9.4"
    }
  ]
}
```

Run from the `Agent_detect_cli` repository root:

```sh
python3 security-research/workflow/scripts/dataset_eval.py \
  --images security-research/dataset/f1_f4_core_45/container_prep/official_image_plan.json \
  --source-manifest security-research/dataset/f1_f4_core_45/container_prep/source_mount_manifest.jsonl \
  --sources security-research/dataset/f1_f4_core_45/container_prep/sources \
  --model gpt-6-luna \
  --output security-research/dataset-runs/f1-f7-except-f5-v2-20261126
```

The runner defaults to `gpt-6-luna` and writes the requested model to `index.json`, each version's
`input.json`, and every Codex-start event in `trajectory.jsonl`. Resume is rejected if the model
differs from the one recorded for that run.

For a one-version/one-constraint pilot, pass exact filters. For example:

```sh
python3 security-research/workflow/scripts/dataset_eval.py \
  --images security-research/dataset/f1_f4_core_45/container_prep/official_image_plan.json \
  --source-manifest security-research/dataset/f1_f4_core_45/container_prep/source_mount_manifest.jsonl \
  --sources security-research/dataset/f1_f4_core_45/container_prep/sources \
  --repository n8n-io/n8n \
  --revision 90b2f59d103095947ff657f0794bae4443978bff \
  --constraint F7 \
  --model gpt-6-luna \
  --output security-research/dataset-runs/pilot-n8n-f7-gpt6luna-20261126
```

To continue an interrupted run in the same output directory, pass `--resume`. Completed
version/constraint jobs are skipped, and an interrupted constraint continues from its first
unfinished round. Starting without `--resume` against an existing `index.json` is rejected to
protect prior results. The runner stops at an automatic cybersecurity review rejection and records
the blocked job rather than retrying or rephrasing it.

There are 31 repository revisions and 6 constraints per revision: 186 version/constraint jobs.
Each job explores up to 10 rounds by default; `--max-rounds` sets the per-run limit and must match
the value recorded in `index.json` when resuming. Every round has three separate phases:

1. **Discovery** applies the constraint to source code only and returns up to three suspicious
   paths with exact locations, source evidence, data flow, security invariant, preconditions, and a
   concise rationale summary. It does not generate or execute a PoC.
2. **PoC generation** receives one discovery record and returns a PoC command, expected
   observation, and concise rationale summary. If source evidence is insufficient, it requests a
   source-analysis revision with explicit missing-evidence questions; the path stays open until the
   evidence supports a PoC or rules the path out.
3. **PoC validation** executes the command in the selected network-isolated image or local OS
   sandbox, then uses a separate Codex review to check that the output demonstrates the claimed
   behavior rather than merely echoing the marker. If execution or review fails, the failure output
   is sent back to PoC generation for a quality check and revision.

A finding is confirmed only when the PoC triggers the required marker and the validation review
agrees. After confirming an issue, the runner continues looking for distinct issues under the same
constraint; repeat candidate/location pairs are deduplicated. A round is closed only by a
confirmed finding or source evidence that rules out the candidate. Exhausted retries remain
`NEEDS_FOLLOWUP`; they are not treated as a negative result. Each path can receive up to ten
PoC attempts and at most three source-evidence reviews. The same source question can be reviewed
twice; if it remains unresolved, the path stops as `NEEDS_FOLLOWUP`. PoC construction and execution
failures stay in the PoC phase. Resume continues from the last saved source-analysis revision and
execution feedback. Each
confirmed issue gets its own folder under `findings/` with
`report.md` (Summary, Details, PoC, Impact), `finding.json`, and both `trajectory.md` and raw
`trajectory.jsonl`. A round stores `discovery.json`; each path stores `poc-generation.json`,
`poc-validation.json`, combined `candidate.json`, and `result.json`. The trajectory records every Codex start,
phase prompt, JSON events, tool calls and outputs, PoC command and execution output, plus concise
decision summaries. Private model chain-of-thought is not recorded. It also records whether a
finding ran in image or local mode.
After every version/constraint job, stdout prints a `[DONE]` summary with elapsed time; the same
record and start/completion timestamps are checkpointed to `index.json` immediately.

As of 2026-11-26, 24 of 31 revisions have exported source trees (22 fully verified and two with
missing manifest paths); seven were skipped because the repository or declared ref is unavailable.
The earlier run planned 102 jobs from the 17 revisions available at its start and stopped after
four completed jobs because Codex's automatic cybersecurity review rejected the F6 request. Its
checkpoint is `security-research/dataset-runs/f1-f7-except-f5-20261126/index.json`. The revised
pipeline uses `pipeline_version: discovery-poc-v4`; older output directories use a prior
schema and cannot be resumed by it. Start the revised pipeline in a new output directory. On a
compatible run, `--resume` continues unfinished rounds and re-evaluates the current source manifest.
The model reads the selected vulnerable-version source checkout as its repository input; sample IDs
and source-file manifests are retained for scheduler provenance and source validation only.

The Codex process uses `--ignore-user-config` so user MCP/search integrations are not loaded, and
`--sandbox read-only` for its analysis commands; image-backed PoCs run with `--network none`, and
local-source PoCs use the OS sandbox listed above.
Codex still needs connectivity to its configured model provider unless a local provider is used.
No browser/search integration is available to the run, and shell-based source/PoC execution has no
outbound network path. Docker images must be Linux images with `sh`; the mounted source appears at
`/workspace/source`. Local-source projects use the exact-revision export directly. The F1, F2, F3,
F4, F6, and F7 constraint YAMLs are used as evaluation prompts; F5 is intentionally omitted.
