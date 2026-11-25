import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.engine import (CONSTRAINTS, add_feedback_explorations, parse_toctou_observation,
                            normalize_toctou, unique_confirmed_finding_count)


class D6ContractTests(unittest.TestCase):
    def test_d6_is_registered_as_independent_constraint(self):
        self.assertIn("D6", CONSTRAINTS)

    def test_accepts_three_deterministic_control_timelines(self):
        record = {"cases": [
            {"name": "normal", "check_state": "member", "use_state": "member",
             "events": ["check", "use"], "authorization_basis": "current membership",
             "sink_effect": "OBSERVED"},
            {"name": "mutation", "check_state": "member", "use_state": "revoked",
             "events": ["check", "mutation", "use"], "authorization_basis": "current membership",
             "sink_effect": "BLOCKED"},
            {"name": "legitimate_exception", "check_state": "approved snapshot",
             "use_state": "revoked after admission", "events": ["check", "mutation", "use"],
             "authorization_basis": "documented immutable admission snapshot", "sink_effect": "OBSERVED"},
        ]}
        parsed, error = parse_toctou_observation("AGENT_HUNT:TOCTOU=" + json.dumps(record))
        self.assertIsNone(error)
        self.assertEqual(parsed, record)

    def test_normalizes_prompted_nested_d6_section_for_runtime_consumers(self):
        section = {"check_use_pairs": [{"pair_id": "check-use-1"}]}
        data = {"discovery": {"toctou": section}}
        normalize_toctou(data)
        self.assertIs(data["toctou"], section)

    def test_rejects_missing_case_and_incorrect_event_order(self):
        record = {"cases": [
            {"name": "normal", "check_state": "allowed", "use_state": "allowed",
             "events": ["check", "use"], "authorization_basis": "membership", "sink_effect": "OBSERVED"},
            {"name": "mutation", "check_state": "allowed", "use_state": "revoked",
             "events": ["check", "use", "mutation"], "authorization_basis": "membership",
             "sink_effect": "OBSERVED"},
        ]}
        _, error = parse_toctou_observation("AGENT_HUNT:TOCTOU=" + json.dumps(record))
        self.assertIn("mutation.events", error)
        self.assertIn("missing legitimate_exception", error)

    def test_rejects_multiple_or_malformed_timing_markers(self):
        _, error = parse_toctou_observation("AGENT_HUNT:TOCTOU={}\nAGENT_HUNT:TOCTOU={}")
        self.assertIn("exactly one", error)
        _, error = parse_toctou_observation("AGENT_HUNT:TOCTOU={bad json}")
        self.assertIn("invalid TOCTOU JSON", error)

    def test_root_cause_labels_do_not_collapse_finding_records(self):
        state = {"constraint_states": {
            "D3": {"finding_queue": [{"status": "CONFIRMED", "root_cause_key": "stale-retry-auth"}]},
            "D6": {"finding_queue": [{"status": "CONFIRMED", "root_cause_key": "stale-retry-auth"},
                                      {"status": "CONFIRMED", "fingerprint": "independent-issue"}]},
        }}
        self.assertEqual(unique_confirmed_finding_count(state), 3)

    def test_d6_timing_feedback_creates_distinct_open_exploration(self):
        work = {"exploration_queue": [{"id": "E-001", "question": "check the first path",
                                      "boundary": "api:update", "priority": 90, "status": "in_progress"}]}
        added, merges = add_feedback_explorations(work, [{
            "question": "Explore the asynchronous activation path with a deterministic barrier.",
            "boundary": "D6-follow-up:async-activation", "priority": 80,
            "kind": "toctou_timing_followup"}], 1)
        self.assertEqual(added, 1)
        self.assertFalse(merges)
        self.assertEqual(work["exploration_queue"][-1]["status"], "open")
        self.assertEqual(work["exploration_queue"][-1]["kind"], "toctou_timing_followup")


if __name__ == "__main__":
    unittest.main()
