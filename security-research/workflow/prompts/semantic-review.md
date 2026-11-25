Independently review this research candidate using source evidence and the orchestrator-recorded test output.
Constraint:
@@CONSTRAINT_YAML@@
Candidate analysis and test intent:
@@ANALYSIS@@
Actual runner record:
@@DYNAMIC_RESULT@@
Target: @@TARGET@@

Return JSON only with candidate_id; defect_status (DEFECT, NO_DEFECT, UNVERIFIED);
security_status (VULNERABILITY, NON_SECURITY, UNVERIFIED, KNOWN); and compatibility field
classification (CONFIRMED, REJECTED, UNVERIFIED, KNOWN). `defect_status` answers whether
observed behavior violates a supported product contract. `security_status` separately answers
whether that defect crosses a security boundary and causes unauthorized impact. A functional
defect may be DEFECT + NON_SECURITY. Use UNVERIFIED where evidence or semantics are insufficient.
CONFIRMED requires VULNERABILITY; REJECTED means the security hypothesis was falsified.
effect_observed (the unauthorized/negative path reached the sensitive sink);
positive_control_passed; negative_control_passed; positive_effect_observed;
negative_effect_observed; negative_effect_blocked; authorization_semantics;
alternative_explanations array; evidence array of path/lines/claim; dynamic_basis; confidence;
coverage_updates array of boundary/status/evidence; next_explorations array of question/boundary/priority;
completion_blockers array.
Every evidence.path must be relative to the target repository root (for example `src/foo.ts`);
do not prefix the target directory name such as `targets/openclaw/` or a workspace-relative path.
For coverage_updates, issue a disposition for each applicable cached baseline boundary, newly
observed independent boundary, and distinct business/security mechanism investigated. Status must
be COVERED, RULED_OUT, NOT_APPLICABLE, or PARTIAL; use a source-grounded label matching the boundary
family/transition or the mechanism key/hypothesis. COMPLETE is based on these dispositions and
queued work, never on the number of passing tests.
If this is D6, assess each Check–Use pair against the recorded checked state, mutation reachability,
use-time state, deterministic event order, protections and project semantics. Distinguish an invalidated
authorization condition from an allowed in-flight snapshot/delegation and from an inconclusive test.
The TOCTOU marker is an observation contract, not proof of a violation. Require the mutation control
to reach the real sink before CONFIRMED; an exception-case effect may be allowed when its authorization
basis justifies it.
CONFIRMED requires an executed differential, positive control effect observed, negative control effect
observed, controls, and a real authorization violation under product semantics. REJECTED requires a
passing positive effect and a blocked negative effect plus source/product semantics that falsify the
hypothesis. Do not infer either outcome from a single aggregate effect marker. Failed/missing tests,
missing controls, or unclear semantics mean UNVERIFIED. Passing existing suites alone is never enough.
Add at least one expansion question in a different entry/boundary family. `evidence` must cite only
target source files with numeric lines; put test and runner references in `dynamic_basis`, not `evidence`.
