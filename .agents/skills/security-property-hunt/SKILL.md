---
name: security-property-hunt
description: Analyze an Agent repository for F1–F7 security-property violations using the existing Agent_detect workflow. Use when selecting one property family or running the seven families for a blind recall experiment.
---

# Security Property Hunt

Run from the repository root with `./agent-detect`. Use the existing project baseline once, then select one or more native constraints `F1`–`F7`; the engine already shares baseline/index context and keeps family queues, dynamic evidence, semantic review and reports separate.

## Method

1. Recover the relevant entities and relations in the selected family YAML. Do not build a whole-repository call graph. Start from a concrete boundary/sink and request a bounded graph only to answer a specific unresolved question.
2. Reuse these analyses across families when their entities overlap:
   - **Authority/Credential Provenance:** principal, grant/delegation, credential/assertion issuer and audience through transforms to recipient and sink.
   - **State/Context Lifecycle:** create, mutate, serialize, key, store, retrieve, resume and consume; bind identity, tenant, runtime and generation.
   - **Approval–Execution Binding:** pending event and immutable action snapshot through decision, restore and final dispatch/effect.
   - **Policy/Execution Equivalence:** compare policy-side and executor-side parsed/canonical/resolved targets and guards.
   - **Configuration/Serialization Provenance:** writer trust and bytes/fields/types/defaults from config or artifact admission to process, network or filesystem effect.
3. Apply only the selected family's L2 proof obligations. Report source paths and line evidence for each transition. Distinguish a candidate location from a correct root-cause judgment and from a dynamically reproduced effect.
4. Before calling behavior suspicious, check the product's public, shared, delegated, service-principal, snapshot, migration and fail-open contracts listed in the family's false-positive checks.
5. Keep the existing workflow lifecycle: source discovery, test plan, authorized and unauthorized local controls, sensitive-effect observation, semantic review, deduplication and report generation. Static suspicion alone is not a confirmed vulnerability.

## Recall discipline

For blind experiments, the detector receives only the staged repository and exact revision. Never put advisory/CVE/issue text, patches, ground-truth labels, or expected paths in prompts, prior notes, environment variables, run names or visible manifests. Freeze the family YAML, Skill and detector configuration before scanning. Match outputs to the private Ground Truth only after the run. Record separately: candidate localization, L2 root-cause correctness, dynamic reproduction, evidence quality, elapsed time and token cost. Keep the unchanged general Agent_detect workflow as the baseline.

Run outputs belong under `security-research/runs/`; do not create per-family duplicate repository indexes or intermediate source graphs. For all families, use one engine run with `--constraint F1,F2,F3,F4,F5,F6,F7` so the baseline is shared.
