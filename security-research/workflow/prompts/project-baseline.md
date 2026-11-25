Perform the once-per-run project understanding and initial repository-wide attack-surface discovery.
Target: @@TARGET@@
Project: @@PROJECT@@; fixed commit: @@COMMIT@@
Shared source index: @@SOURCE_INDEX@@
Selected constraint IDs: @@CONSTRAINTS@@
Read project documentation, architecture, business flows and authorization semantics, then identify
entry families, component/trust boundaries, resource and authority resolution, lifecycle stages,
delegation, persistence/resume mechanisms and sensitive operations. Discover them from source without
preselecting functions or known vulnerability paths. Do not generate candidates, tests, conclusions,
or a global code graph. Do not edit target files, contact network services or use real credentials.
Return JSON only: understanding (business_flow, authorization_model, trust_boundaries, evidence),
surfaces (at least two distinct families; each has entrypoint_family, transition, evidence).
Every evidence object needs target-relative path, numeric lines, and claim. This baseline will be
cached and reused by all constraint-specific exploration rounds.
