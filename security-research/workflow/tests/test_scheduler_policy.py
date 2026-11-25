import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "scheduler_policy.py"
SPEC = importlib.util.spec_from_file_location("agent_hunt_scheduler_policy", MODULE_PATH)
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)


class SchedulerPolicyTests(unittest.TestCase):
    def test_semantic_dedup_ignores_case_punctuation_and_unicode_width(self):
        bucket = {}
        self.assertTrue(policy.add_semantic_item(bucket, "API／Webhook Boundary"))
        self.assertFalse(policy.add_semantic_item(bucket, "api/webhook-boundary"))
        self.assertEqual(len(bucket), 1)

    def test_no_gain_counter_triggers_one_global_rediscovery(self):
        work = {"progress": policy.default_progress()}
        discovery = {"discovery": {"surfaces": [], "candidates": []}}
        for round_no in range(1, 5):
            delta = policy.update_round_progress(work, discovery,
                {"all_passed": True, "results": []}, {}, round_no)
            self.assertEqual(sum(delta[k] for k in ("boundaries", "testable_hypotheses",
                                                     "effective_dynamic_validations")), 0)
        rd = work["progress"]["global_rediscovery"]
        self.assertTrue(rd["pending"])
        self.assertFalse(rd["attempted"])
        work["progress"]["global_rediscovery"].update(
            {"pending": False, "attempted": True, "completed": True})
        policy.update_round_progress(work, discovery,
            {"all_passed": True, "results": []}, {}, 5)
        self.assertFalse(work["progress"]["global_rediscovery"]["pending"])

    def test_effective_validation_requires_real_controlled_dynamic_results(self):
        work = {"progress": policy.default_progress()}
        discovery = {"discovery": {"surfaces": [], "candidates": [{
            "candidate_id": "C1", "mechanism_key": "delegate-scope",
            "suspected_failure": "delegated token gains project scope"}]},
            "analysis": {"candidate_id": "C1"}}
        invalid = {"all_passed": True, "total_reported_tests": 500, "results": []}
        policy.update_round_progress(work, discovery, invalid, {}, 1)
        self.assertEqual(work["progress"]["effective_dynamic_validations"], {})
        valid = {"all_passed": True, "attempt": 1, "results": [{
            "target_unchanged": True, "exit_code": 0,
            "control_effects": {"positive": "OBSERVED", "negative": "BLOCKED"},
            "control_observations": {"positive": True, "negative": True}}]}
        policy.update_round_progress(work, discovery, valid, {}, 2)
        self.assertEqual(len(work["progress"]["effective_dynamic_validations"]), 1)
        policy.update_round_progress(work, discovery, valid, {}, 3)
        self.assertEqual(len(work["progress"]["effective_dynamic_validations"]), 1)

    def test_coverage_requires_baseline_boundary_dispositions_not_test_count(self):
        baseline = {"surfaces": [
            {"entrypoint_family": "HTTP API", "transition": "request to executor"},
            {"entrypoint_family": "Queue worker", "transition": "job to executor"}]}
        work = {"coverage": {"a": {"boundary": "HTTP API / request to executor",
                                     "status": "COVERED"}},
                "progress": policy.default_progress(), "reported_test_count": 9999}
        self.assertFalse(policy.coverage_complete(work, baseline))
        work["coverage"]["b"] = {"boundary": "Queue worker / job to executor", "status": "RULED_OUT"}
        work["progress"]["testable_hypotheses"]["project scope escalation"] = {
            "mechanism_key": "project scope escalation", "hypothesis": "delegated identity widens project scope"}
        self.assertFalse(policy.coverage_complete(work, baseline))
        work["coverage"]["c"] = {"boundary": "project scope escalation", "status": "RULED_OUT"}
        self.assertTrue(policy.coverage_complete(work, baseline))

    def test_high_priority_unverified_candidate_prevents_discovery_convergence(self):
        work = {"progress": policy.default_progress(), "exploration_queue": [],
                "finding_queue": [{"id": "C1", "status": "UNVERIFIED", "priority": 95}]}
        work["progress"]["global_rediscovery"].update({"attempted": True, "completed": True})
        self.assertEqual(policy.constraint_status(work, {"surfaces": []}), "CONTINUE")
        work["finding_queue"][0]["verification_attempted"] = True
        self.assertEqual(policy.constraint_status(work, {"surfaces": []}), "BLOCKED")

    def test_high_priority_candidate_in_any_constraint_preempts_global_rediscovery(self):
        state = {"constraint_states": {
            "D1": {"finding_queue": []},
            "D2": {"finding_queue": [{"id": "C2", "status": "PENDING", "priority": 90}]},
        }}
        self.assertTrue(policy.has_high_priority_unverified(state))
        state["constraint_states"]["D2"]["finding_queue"][0]["verification_attempted"] = True
        self.assertFalse(policy.has_high_priority_unverified(state))

    def test_budget_pause_is_distinct_from_completion_and_preserves_progress(self):
        work = {"progress": policy.default_progress(), "exploration_queue": [
            {"id": "E1", "status": "open"}], "finding_queue": []}
        state = {"constraint_states": {"D1": work}, "project_baseline": {"surfaces": []}}
        self.assertEqual(policy.refresh_run_status(state, budget_paused=True), "PAUSED_BUDGET")
        self.assertEqual(work["exploration_queue"][0]["status"], "open")
        self.assertEqual(policy.refresh_run_status(state, budget_paused=False), "CONTINUE")

    def test_constraints_can_converge_independently(self):
        baseline = {"surfaces": [{"entrypoint_family": "API", "transition": "API to tool"}]}
        done = {"progress": policy.default_progress(), "exploration_queue": [],
                "finding_queue": [], "coverage": {"D1:API": {
                    "boundary": "API to tool", "status": "COVERED"}}}
        done["progress"]["global_rediscovery"].update({"attempted": True, "completed": True})
        active = {"progress": policy.default_progress(), "exploration_queue": [
            {"id": "E1", "status": "open"}], "finding_queue": [], "coverage": {}}
        state = {"constraint_states": {"D1": done, "D2": active}, "project_baseline": baseline}
        self.assertEqual(policy.refresh_run_status(state), "CONTINUE")
        self.assertEqual(done["progress"]["status"], "COMPLETE")
        self.assertEqual(active["progress"]["status"], "CONTINUE")

    def test_no_artifact_codex_failure_refunds_round_but_keeps_task_and_call_record(self):
        exploration = {"id": "E1", "status": "in_progress"}
        work = {"current_round": 4, "rounds_started": 4}
        state = {"current_round": 4, "current_constraint": "D1", "current_stage": "discovery-analysis",
                 "run_status": "CONTINUE", "budget": {"rounds_started": 4, "codex_calls": 9}}

        self.assertTrue(policy.refund_unproductive_round(
            state, work, exploration, 4, "Codex safety refusal before output"))

        self.assertEqual(state["budget"]["rounds_started"], 3)
        self.assertEqual(state["budget"]["codex_calls"], 9)
        self.assertIsNone(state["current_round"])
        self.assertIsNone(state["current_constraint"])
        self.assertIsNone(work["current_round"])
        self.assertEqual(exploration["status"], "open")
        self.assertEqual(exploration["last_attempt"]["result"], "no_artifact")
        self.assertEqual(state["run_status"], "CONTINUE")

    def test_unproductive_refund_does_not_change_a_different_active_round(self):
        exploration = {"id": "E1", "status": "in_progress"}
        work = {"current_round": 5, "rounds_started": 5}
        state = {"current_round": 5, "budget": {"rounds_started": 5, "codex_calls": 2}}

        self.assertFalse(policy.refund_unproductive_round(state, work, exploration, 4, "no output"))
        self.assertEqual(state["budget"]["rounds_started"], 5)
        self.assertEqual(work["current_round"], 5)
        self.assertEqual(exploration["status"], "in_progress")

    def test_deferred_constraint_is_recorded_once_for_next_invocation(self):
        state = {}
        policy.defer_constraint_once(state, "D5")
        policy.defer_constraint_once(state, "D5")
        policy.defer_constraint_once(state, None)
        self.assertEqual(state["scheduler_skip_constraints_once"], ["D5"])

    def test_pending_round_precedes_new_work_and_can_be_skipped_once(self):
        state = {"constraints": ["D1", "D2"], "current_round": None,
            "constraint_cursor": -1, "budget": {"rounds_started": 1, "max_rounds": 4,
                "codex_calls": 0, "max_codex_calls": 10},
            "constraint_states": {
                "D1": {"current_round": 2, "round_deltas": [], "progress": policy.default_progress(),
                    "exploration_queue": [{"id": "E1", "status": "in_progress"}]},
                "D2": {"current_round": None, "rounds_started": 0,
                    "progress": policy.default_progress(),
                    "exploration_queue": [{"id": "E2", "status": "open", "priority": 100}]},
            }}
        selected = policy.select_next_exploration(state)
        self.assertEqual((selected[0], selected[2]["id"], selected[3]), ("D1", "E1", 2))

        selected = policy.select_next_exploration(state, {"D1"})
        self.assertEqual((selected[0], selected[2]["id"], selected[3]), ("D2", "E2", None))

    def test_candidate_verification_preempts_higher_priority_exploration(self):
        state = {"constraints": ["D1", "D2"], "current_round": None,
            "constraint_cursor": -1, "budget": {"rounds_started": 0, "max_rounds": 4,
                "codex_calls": 0, "max_codex_calls": 10},
            "constraint_states": {
                "D1": {"current_round": None, "rounds_started": 0,
                    "progress": policy.default_progress(),
                    "exploration_queue": [{"id": "E1", "status": "open", "priority": 100}]},
                "D2": {"current_round": None, "rounds_started": 0,
                    "progress": policy.default_progress(),
                    "exploration_queue": [{"id": "E2", "status": "open", "priority": 1,
                                           "kind": "candidate_verification"}]},
            }}
        selected = policy.select_next_exploration(state)
        self.assertEqual((selected[0], selected[2]["id"]), ("D2", "E2"))


if __name__ == "__main__":
    unittest.main()
