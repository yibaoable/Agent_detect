Perform one source-grounded constraint-specific security research round. Do not edit target files,
contact network services, or use real credentials.
Target: @@TARGET@@
Project: @@PROJECT@@
Round number: @@ROUND@@
Active constraint: @@CONSTRAINT@@ (return candidates for this constraint only).
Selected YAML constraint:
@@CONSTRAINT_YAML@@
@@PROPERTY_WORKFLOWS@@
Cached project understanding and initial attack surfaces (already completed once; reuse them):
@@BASELINE@@
Shared source index: @@SHARED_CONTEXT@@/source-index.json
Shared runner environment profile: @@SHARED_CONTEXT@@/environment.json
Reusable bounded local graphs:
@@LOCAL_GRAPHS@@
Exploration Queue item:
@@EXPLORATION@@
Candidate requiring priority verification (if applicable):
@@VERIFICATION@@
Prior rounds:
@@PRIOR_ROUNDS@@
Previously recorded findings for this project/constraint (avoid repeating the same mechanism):
@@HISTORY@@
Prior notes (context only; verify independently and avoid covered paths):
@@NOTES@@

Do not repeat project understanding or the initial repository-wide attack-surface discovery. Use the
cached baseline and explore this constraint's queue item; add only newly discovered constraint-specific
surfaces. Do not assume route/function names. Compare at least two relevant boundary
families. Build no global graph; request a bounded local graph only for a concrete unresolved question.
If this is a candidate_verification item, independently analyze its candidate and attempt a distinct
boundary or delegation path plus a fresh local dynamic differential before treating it as resolved.
Select a testable candidate, trace principal/resource/authorization through at least three transitions
to a sink, include a benign explanation, and define an authorized vs unauthorized/changed-context
differential using local fakes. Do not write test source in this phase. Seed at least one next-round
question in a different boundary family.

When the active constraint is D6, use the dedicated Check–Use protocol from its YAML. Across the
repository discover Check, Use, security-relevant Mutable State, reachable Mutation paths and
Protection mechanisms without assuming named endpoints. Before treating a mutation as dangerous,
establish project semantics for admission-time snapshots, revocation, delegation, in-flight work,
transactions and sharing. The discovery JSON must additionally contain:
toctou.check_use_pairs: [{{pair_id, check, checked_state, check_evidence, use, sensitive_effect,
use_evidence, mutations:[{{state, operation, reachable, controllable, evidence}}], protections:[...]}}].
Document protections as an explicit "none found" entry when appropriate. For every pair explain
whether the mutation can actually affect the checked condition at Use time. The validation_intent
must additionally include normal_state, mutation, legitimate_exception and timing_barrier. Design a
new deterministic test barrier (event/latch/hook/transaction boundary, not sleep) and exercise three
cases: unchanged normal state, controlled security-state mutation between Check and Use, and a
legitimate exception such as an authorized immutable snapshot if project semantics support one.
These timing cases and marker requirements belong to the separate test-generation stage. This
analysis stage must only document the source-grounded timing barrier and expected observations; do not
write test source, claim execution, or emit runtime markers. A malformed or incomplete timing record
makes a dynamic attempt invalid and leaves the same Exploration Queue item unfinished; repeated
identical failure signatures may block automatic retry for analyst review. Do not
infer a vulnerability classification from control outcomes alone. Feed failed timing experiments into
a distinct follow-up boundary.

Return one JSON object with these required fields (the Orchestrator attaches the cached understanding):
discovery: surfaces (new constraint-specific surfaces only; may be empty; each has entrypoint_family,
transition, evidence), candidates (candidate_id,
constraint, mechanism_key, entrypoint_family, transition, suspected_failure, principal, resource, sink,
priority from 0 to 100, evidence)
Candidates may optionally include `related_constraints` (configured IDs) when the same concrete issue
also satisfies another constraint. Keep each constraint's assessment/report separate. Do not assign
root-cause categories or merge finding records based on a root-cause label.
analysis: candidate_id, principal, resource, authorization_basis, sink, trace (at least three steps,
each with component, principal, resource, authorization, evidence object), evidence, alternative_explanation,
graph_request (null or a bounded reason); optional local_graphs array of question/evidence/nodes/edges
for bounded graphs actually constructed to answer a candidate question (at most 200 nodes/500 edges).
validation_intent: positive_control, negative_control, sensitive_effect, expected_observation
proposed_feedback: next_explorations (question, boundary, priority), coverage_notes

Evidence objects require target-relative path, numeric lines or line range, and claim. The
analysis.trace evidence field must be one evidence object, not an array. The separate test-generation
stage owns test-source paths, test implementation, and runner assertions; do not include test code,
test paths, or claims about test execution here. Output JSON only.
