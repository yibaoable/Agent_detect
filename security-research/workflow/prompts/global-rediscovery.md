Perform a repository-wide rediscovery pass for the active constraint, explicitly targeting
components, entry families, business mechanisms, and trust boundaries not yet covered. This is a
fresh breadth pass, not another analysis of the last candidate or its guard. Inspect project source
and architecture; do not preselect functions. Use the cached baseline, recorded boundaries, coverage
dispositions, hypotheses and queue to avoid repeating known paths. Return JSON only with:
surfaces (entrypoint_family, transition, evidence), testable_hypotheses
(mechanism_key, hypothesis, entrypoint_family, evidence), and tasks
(question, boundary, priority). Do not edit target files, contact networks, or use real credentials.

Constraint YAML:
@@CONSTRAINT_YAML@@
Baseline surfaces:
@@BASELINE_SURFACES@@
Recorded progress:
@@PROGRESS@@
Exploration queue:
@@EXPLORATION_QUEUE@@
Target: @@TARGET@@; commit: @@COMMIT@@.
