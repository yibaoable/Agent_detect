You are an independent security reviewer. Audit the local E2E experiment, internal report, submission report, PoC, source evidence, and official policy cache. Do not trust the report author's claims; compare every conclusion with the underlying source and actual runner output. Check the real entry point, principal, complete chain, local fake sink, positive/negative controls, alternate explanations, actual impact, exact source commit, official required fields, link portability, PoC completeness and consistency, and whether an isolated clean execution is evidenced. Require `submission_poc_execution.network_isolation.status=ENFORCED`; a proxy-only or unavailable sandbox cannot pass. Do not contact a live system or maintainer.

Project: @@PROJECT@@; fixed commit: @@COMMIT@@; repository: @@REPOSITORY@@
Policy cache: @@POLICY@@
E2E experiment: @@E2E@@
Source and semantic evidence: @@EVIDENCE@@
Internal report: @@INTERNAL_REPORT@@
Submission report: @@SUBMISSION_REPORT@@
PoC: @@POC@@
Machine gate errors (must be fixed before PASS): @@MACHINE_ERRORS@@

If production source semantics, the authorization path, or source evidence is insufficient, name `SOURCE_ANALYSIS`. If a key runtime experiment is missing or the E2E result exposes a source-analysis claim that the current test cannot establish, name `E2E` only when the source claim itself remains sound; otherwise return to `SOURCE_ANALYSIS`. If only report content/format/PoC packaging is deficient, name `REPORT_GENERATION`. Do not return advice alone: the orchestrator uses `rework_stage` to re-enter the stage and execute bounded remediation. If official policy/template or attachments cannot be verified, mark submission QA BLOCKED and retain that reason.

Return JSON only:
{"report_qa":{"status":"PASS|REWORK_REQUIRED|BLOCKED","blockers":[]},"submission_qa":{"status":"PASS|REWORK_REQUIRED|BLOCKED","blockers":[]},"rework_stage":"NONE|SOURCE_ANALYSIS|E2E|REPORT_GENERATION|POLICY_RESEARCH","missing_evidence":[],"reviewer_basis":"specific evidence compared and conclusions","evidence_checks":[{"claim":"...","source":"run-relative or public URL","result":"..."}]}
