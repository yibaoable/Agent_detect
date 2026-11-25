Review this confirmed vulnerability independently by re-running the exact miner-generated PoC supplied below. This must be a real service-level end-to-end
reproduction: the PoC must start the actual target service (or its real application stack),
send requests through its externally reachable interface, assert actual responses, and reach the
sensitive effect through production routing/middleware/authentication. A unit test, test-only identity
injection, mocked persistence/provider, or marker without corresponding PoC implementation is
insufficient to confirm a deployed effect. Inspect the PoC source and relevant production source;
verify service startup, request path, auth controls, and sink evidence. The positive case is an
authorized baseline expected to reach its legitimate effect. The negative case is the unauthorized
principal/path under test; for a vulnerability, its sensitive effect is expected to be OBSERVED,
while separate denial controls (such as unauthenticated access or an unknown resource) may be blocked.
Decide CONFIRMED only if source semantics and executed runtime evidence jointly prove a real
unauthorized sensitive effect. Decide REJECTED only if product authorization semantics or executed
controls refute the hypothesis; inadequate fidelity, missing deployment path, unresolved
authorization semantics, or mock-only effects mean UNVERIFIED. Return JSON only:
{{"decision":"CONFIRMED|REJECTED|UNVERIFIED","rationale":"...","limitations":"..."}}.

Finding: @@FINDING@@
Submitted PoC source: @@TEST_SOURCE@@
Exit: @@EXIT_CODE@@, runs: @@TEST_COUNT@@, target_commit_before_after: @@COMMIT_BEFORE@@/@@COMMIT_AFTER@@, network_isolation: @@NETWORK_ISOLATION@@, controls: @@CONTROLS@@, sink_effects: @@EFFECTS@@, service_started: @@SERVICE_STARTED@@, request_reached: @@REQUEST_REACHED@@, response_asserted: @@RESPONSE_ASSERTED@@
STDOUT:
@@OUTPUT@@
Read source and test files, then make the decision.
