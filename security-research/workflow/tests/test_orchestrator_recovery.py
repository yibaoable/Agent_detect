import json
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import engine as orchestrator


class OrchestratorRecoveryTests(unittest.TestCase):
    def test_codex_exit_without_artifact_preserves_open_work_and_continues(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "run"
            target = root / "target"
            run.mkdir()
            target.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=target, check=True)
            (target / "source.txt").write_text("local target source\n")
            subprocess.run(["git", "add", "source.txt"], cwd=target, check=True)
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                            "commit", "-qm", "initial"], cwd=target, check=True)
            target_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=target,
                                           text=True, capture_output=True, check=True).stdout.strip()
            target_initial_snapshot = orchestrator.target_snapshot(target)
            fake_codex = root / "codex-fails"
            fake_codex.write_text("#!/bin/sh\nexit 42\n")
            fake_codex.chmod(0o755)
            state = {
                "schema_version": 3,
                "run_id": "unit-test-run",
                "project": "fixture",
                "target": str(target),
                "target_commit": target_commit,
                "target_initial_snapshot": target_initial_snapshot,
                "constraints": ["D1"],
                "constraint_snapshot": {"D1": "id: D1\\nname: test\\ninvariant: test"},
                "project_test_profile": {
                    "runner_env": "", "runner_default": "python3", "argv": ["-V"],
                    "cwd": ".", "env": {}, "result_pattern": "(\\d+) passed",
                },
                "budget": {"max_rounds": 2, "rounds_started": 0,
                           "codex_calls": 0, "max_codex_calls": 5},
                "run_status": "CONTINUE",
                "current_round": None,
                "current_stage": None,
                "current_constraint": None,
                "constraint_cursor": -1,
                "constraint_states": {"D1": {
                    "exploration_queue": [{"id": "E1", "question": "discover", "boundary": "source",
                                           "priority": 100, "status": "open"}],
                    "finding_queue": [], "coverage": {}, "rounds": [],
                    "rounds_started": 0, "current_round": None,
                    "progress": orchestrator.default_progress(),
                }},
            }
            (run / "state.json").write_text(json.dumps(state))
            original_codex = orchestrator.CODEX
            orchestrator.CODEX = [str(fake_codex)]
            try:
                orchestrator._run_command_locked(run, rounds=1)
            finally:
                orchestrator.CODEX = original_codex

            saved = json.loads((run / "state.json").read_text())
            task = saved["constraint_states"]["D1"]["exploration_queue"][0]
            self.assertEqual(saved["run_status"], "CONTINUE")
            self.assertEqual(saved["budget"]["rounds_started"], 0)
            self.assertEqual(saved["budget"]["codex_calls"], 1)
            self.assertEqual(task["status"], "open")
            self.assertEqual(saved["constraint_states"]["D1"]["finding_queue"], [])
            self.assertTrue(list((run / "logs").rglob("project-baseline-*.stderr")))

    def test_pending_round_without_discovery_is_reopened_and_refunded(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            work = {
                "current_round": 2,
                "rounds_started": 2,
                "exploration_queue": [{"id": "E1", "status": "in_progress"}],
                "finding_queue": [],
            }
            state = {
                "current_round": 2,
                "current_constraint": "D1",
                "current_stage": "discovery-analysis",
                "run_status": "CONTINUE",
                "budget": {"rounds_started": 2, "codex_calls": 4},
                "constraint_states": {"D1": work},
            }

            recovered = orchestrator.recover_pending_without_discovery(run, state)

            self.assertEqual(recovered["exploration_id"], "E1")
            self.assertTrue(recovered["round_refunded"])
            self.assertEqual(state["scheduler_skip_constraints_once"], ["D1"])
            self.assertEqual(state["budget"]["rounds_started"], 1)
            self.assertEqual(state["budget"]["codex_calls"], 4)
            self.assertEqual(work["exploration_queue"][0]["status"], "open")
            self.assertEqual(work["finding_queue"], [])
            self.assertIsNone(state["current_round"])
            self.assertIsNone(state["current_constraint"])

    def test_pending_round_with_discovery_is_preserved_for_resume(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            state = {
                "current_round": 2,
                "current_constraint": "D1",
                "budget": {"rounds_started": 2, "codex_calls": 4},
                "constraint_states": {"D1": {
                    "current_round": 2,
                    "exploration_queue": [{"id": "E1", "status": "in_progress"}],
                }},
            }
            rdir = orchestrator.round_directory(run, state, 2)
            rdir.mkdir(parents=True)
            (rdir / "discovery.json").write_text(json.dumps({"preserve": True}))

            self.assertIsNone(orchestrator.recover_pending_without_discovery(run, state))
            self.assertEqual(state["budget"]["rounds_started"], 2)
            self.assertEqual(state["current_round"], 2)
            self.assertEqual(state["constraint_states"]["D1"]["exploration_queue"][0]["status"], "in_progress")

    def test_stale_round_pointer_without_in_progress_item_is_cleared(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            work = {
                "current_round": 7,
                "rounds_started": 3,
                "exploration_queue": [{"id": "E2", "status": "open"}],
            }
            state = {
                "current_round": 7,
                "current_constraint": "D1",
                "budget": {"rounds_started": 7, "codex_calls": 8},
                "constraint_states": {"D1": work},
            }
            recovered = orchestrator.recover_pending_without_discovery(run, state)

            self.assertTrue(recovered["round_refunded"])
            self.assertEqual(work["exploration_queue"][0]["status"], "open")
            self.assertNotIn("last_attempt", work["exploration_queue"][0])
            self.assertEqual(work["rounds_started"], 2)
            self.assertEqual(state["budget"]["rounds_started"], 6)
            self.assertEqual(state["budget"]["codex_calls"], 8)
            self.assertIsNone(state["current_round"])


if __name__ == "__main__":
    unittest.main()
