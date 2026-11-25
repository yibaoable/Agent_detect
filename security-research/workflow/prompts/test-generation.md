Generate local regression/contract tests from this validated analysis package.
Do not change its behavior contract. If evidence is insufficient or contradictory, return
{{"needs_analysis":true,"reason":"...","missing_evidence":[...]}} instead of guessing.
Use harmless local fakes only; do not use credentials, network services, or edit target files.
Cover the authorized positive and unauthorized/changed-context negative controls. Emit exactly one
`AGENT_HUNT:POSITIVE_CONTROL=PASS`, one `AGENT_HUNT:NEGATIVE_CONTROL=PASS`, one
`AGENT_HUNT:POSITIVE_SENSITIVE_EFFECT=OBSERVED|BLOCKED`, and one
`AGENT_HUNT:NEGATIVE_SENSITIVE_EFFECT=OBSERVED|BLOCKED`. For D6, use the deterministic
Check–Mutation–Use contract in the analysis.
Keep test sources outside the target repository. Use path
`tests/@@CONSTRAINT@@/round-@@ROUND_PADDED@@/test_candidate.py` for pytest projects, or a
runner-appropriate suffix. For project OpenClaw, use a Vitest-compatible `.test.ts` or `.test.js`
file and import target modules using an absolute path rooted at the target checkout because the test
runs from the isolated run directory. Do not claim that tests passed.
Project: @@PROJECT@@; constraint: @@CONSTRAINT@@; target: @@TARGET@@.
Runner profile: @@RUNNER_PROFILE@@
Analysis package:
@@ANALYSIS@@
Return JSON only: {{"needs_analysis":false,"test_artifacts":[{{"path":"tests/@@CONSTRAINT@@/round-@@ROUND_PADDED@@/test_candidate@@TEST_SUFFIX@@","purpose":"...","content":"complete test source"}}]}}.
