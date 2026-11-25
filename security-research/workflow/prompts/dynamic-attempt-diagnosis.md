The candidate-specific dynamic attempt failed its execution/evidence contract. The exploration item
and round remain unfinished; repeated identical failure signatures can block automatic retry for
analyst review. Classify the cause as ENVIRONMENT, TEST_IMPLEMENTATION, ANALYSIS_GAP, or
INCONCLUSIVE. If the source trace, principal/resource mapping, authorization semantics, or expected
behavior is unsupported or contradicted, use ANALYSIS_GAP and return missing source evidence without
rewriting assertions to fit the old analysis. Use INCONCLUSIVE when available evidence cannot
distinguish these causes; do not guess or change the test. For ENVIRONMENT or INCONCLUSIVE, return
diagnosis, reason, and missing_evidence only. For ANALYSIS_GAP, return diagnosis, reason, and
missing_evidence only. Return corrected test_artifacts only for TEST_IMPLEMENTATION. Do not claim a
vulnerability conclusion.
Use only local mocks and harmless sinks, do not contact networks or use credentials, and do not edit
target files. Keep a positive authorized control and a negative unauthorized/changed-context control.
Each test must emit exactly one PASS marker for each control and exactly one separate sensitive-effect
marker per control (OBSERVED or BLOCKED). Return JSON only. For TEST_IMPLEMENTATION use
{{"diagnosis":"TEST_IMPLEMENTATION","reason":"...","missing_evidence":[],"test_artifacts":[{{"path":"tests/...",
"purpose":"...","content":"complete test source"}}]}}. For ANALYSIS_GAP, ENVIRONMENT, or INCONCLUSIVE,
return {{"diagnosis":"...","reason":"...","missing_evidence":[]}} without test_artifacts.
Target: @@TARGET@@; run directory: @@RUN_DIR@@; constraint: @@CONSTRAINT@@.

Candidate analysis and validation intent:
@@ANALYSIS@@
@@VALIDATION_INTENT@@
For D6, repair the `AGENT_HUNT:TOCTOU=<JSON>` observation to contain exactly one valid record with
normal, mutation and legitimate_exception cases, Check state, Use state, ordered events, authorization
basis and observed sink effect. Keep the same test candidate and add no timing sleeps.
Current tests:
@@CURRENT_TESTS@@
Failed attempt summary:
@@FAILED_ATTEMPT@@
The attempt's stdout/stderr files are available at the listed run-relative paths.
