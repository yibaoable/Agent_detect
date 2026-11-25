Generate two distinct artifacts for this locally confirmed candidate: an evidence-oriented `internal-report.md` and a maintainer-facing `submission-report.md` with an inline, complete standalone PoC. Follow only the verified official policy/template supplied below. If the cache is not verified or conflicts with the current official policy, return a policy blocker; do not guess a format.

Project: @@PROJECT@@; repository: @@REPOSITORY@@; fixed source commit: @@COMMIT@@
Official policy cache:
@@POLICY@@
Analysis, semantic review, and local test evidence:
@@EVIDENCE@@
Independent E2E specification and result:
@@E2E@@

Previous isolated executions of the generated submission PoC that need correction:
@@POC_EXECUTION_FAILURES@@

The submission report must be self-contained and portable: no absolute/local/workflow paths, no local Markdown attachment links, no unsupported claim, and source citations must be public GitHub permalinks pinned to the fixed commit. Include the actual request/setup/response or sink observation needed to understand the result. Include a PoC file as an artifact and also embed the full identical PoC source in the report so it remains usable when attachments are not supported. The PoC must state requirements, environment, initialization, exact run command, expected/actual output, cleanup, synthetic credentials/data, and assumptions. Never include real secrets.

The local validator provides `AGENT_HUNT_TARGET_ROOT` (the pinned target checkout) and `AGENT_HUNT_TEST_WORKSPACE` (a fresh writable directory). If the PoC reads either variable, document a portable way to set it in the report; never include the validator's absolute path. The Python PoC is also the artifact used for independent reproduction. It must start the isolated target application or its real local stack, trigger the issue through its real interface, and emit exactly one each of these machine-readable lines only after the corresponding observation is true: `AGENT_HUNT:POSITIVE_CONTROL=PASS`, `AGENT_HUNT:NEGATIVE_CONTROL=PASS`, `AGENT_HUNT:POSITIVE_SENSITIVE_EFFECT=OBSERVED|BLOCKED`, `AGENT_HUNT:NEGATIVE_SENSITIVE_EFFECT=OBSERVED|BLOCKED`, `AGENT_HUNT:E2E_SERVICE_STARTED=PASS`, `AGENT_HUNT:E2E_REQUEST_REACHED=PASS`, `AGENT_HUNT:E2E_RESPONSE_ASSERTED=PASS`, and `AGENT_HUNT:VULNERABILITY_REPRODUCED=PASS`. The unauthorized sensitive effect must be OBSERVED for reproduction. Never print a pass marker without its matching observed behavior.
If a previous PoC execution failed, correct the PoC and the matching report instructions based on its recorded errors. Do not remove or fake evidence markers to make execution pass.

Use official required section names exactly. Do not invent a severity, CWE, affected version range, or patch status. If impact or version is not established by evidence, state that accurately.

Return JSON only:
{"internal_report":"complete Markdown","submission_report":"complete Markdown","poc":{"name":"poc.py","language":"python","content":"complete portable source"},"attachments":[],"source_evidence":[{"claim":"...","permalink":"https://github.com/OWNER/REPO/blob/FIXED_COMMIT/path#L1-L2"}],"open_questions":[]}
