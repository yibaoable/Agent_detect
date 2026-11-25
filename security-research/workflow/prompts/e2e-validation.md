Create a candidate-specific end-to-end test that independently establishes the vulnerability through the target application's real entry point, real permission principal, and complete execution chain. Run only against the pinned local checkout. Use an isolated local fake sensitive sink; do not contact networks or use credentials.

Project: @@PROJECT@@; constraint: @@CONSTRAINT@@; pinned commit: @@COMMIT@@
Target checkout: @@TARGET@@
Local confirmation and source analysis:
@@ANALYSIS@@
Existing locally executed differential and semantic review:
@@LOCAL_EVIDENCE@@

The test must document and execute a legitimate authorized positive control and an unauthorized negative control, demonstrate the actual fake-sink effect, test needed normal/negative controls, and rule out plausible alternate explanations. Use deterministic synchronization, not sleeps. Do not merely replay a lower-level unit method when the claim is about the application route. Test code must be independent, self-contained within the run, use synthetic principals/data, and be runnable with the configured project runner. Do not change target code.

Return JSON only:
{"e2e_spec":{"entrypoint":"real application route/CLI/UI entry","principal":"actual test principal and role","authorization_boundary":"...","execution_chain":["entry","...","sink"],"sink":"...","sink_is_local_fake":true,"environment":"...","setup":"...","run_command":"...","expected_observation":"...","cleanup":"...","alternative_explanations":["..."]},"test_artifacts":[{"path":"tests/@@CONSTRAINT@@/round-@@ROUND_PADDED@@/e2e/source/test_e2e.py","purpose":"...","content":"complete source"}]}

The test must print exactly one each of AGENT_HUNT:POSITIVE_CONTROL=PASS, AGENT_HUNT:NEGATIVE_CONTROL=PASS, AGENT_HUNT:POSITIVE_SENSITIVE_EFFECT=OBSERVED|BLOCKED, AGENT_HUNT:NEGATIVE_SENSITIVE_EFFECT=OBSERVED|BLOCKED. For a CONFIRMED local candidate, the authorized positive and unauthorized negative sink effects are both expected to be OBSERVED. Do not claim the E2E passed.
