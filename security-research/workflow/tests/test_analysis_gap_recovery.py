import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import engine


class AnalysisGapRecoveryTests(unittest.TestCase):
    def test_dynamic_analysis_gap_revises_analysis_and_reuses_test_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run, target = root / "run", root / "target"
            run.mkdir()
            (target / "src").mkdir(parents=True)
            (target / "src/app.py").write_text("def write(): pass\n")
            baseline = {
                "understanding": {
                    "business_flow": "request to write", "authorization_model": "entry check",
                    "trust_boundaries": ["request to sink"],
                    "evidence": [{"path": "src/app.py", "lines": "1", "claim": "Write entry."}],
                },
                "surfaces": [
                    {"entrypoint_family": "API", "transition": "request to write",
                     "evidence": [{"path": "src/app.py", "lines": "1", "claim": "API entry."}]},
                    {"entrypoint_family": "worker", "transition": "job to write",
                     "evidence": [{"path": "src/app.py", "lines": "1", "claim": "Worker entry."}]},
                ],
            }
            state = {
                "run_id": "analysis-gap-test", "project": "fixture", "constraints": ["D1"],
                "current_constraint": "D1", "current_round": 1, "target": str(target),
                "run_status": "CONTINUE", "project_baseline": baseline,
                "budget": {"rounds_started": 1, "max_rounds": 3, "codex_calls": 0, "max_codex_calls": 10},
                "round_stages": {}, "constraint_states": {"D1": {
                    "exploration_queue": [{"id": "E-1", "status": "in_progress",
                                           "question": "analyze access", "boundary": "API"}],
                    "finding_queue": [], "coverage": {}, "rounds": [],
                    "discovered_candidates": {}, "deduplicated_candidates": [],
                    "progress": engine.default_progress(), "rounds_started": 1, "current_round": 1}},
            }
            rdir = engine.round_directory(run, state, 1)
            rdir.mkdir(parents=True)
            test_path = "tests/D1/round-01/source/test_access.py"
            source = "print('old test')\n"
            discovery = {
                "understanding": baseline["understanding"],
                "discovery": {"surfaces": baseline["surfaces"], "candidates": [{
                    "candidate_id": "C-1", "constraint": "D1", "mechanism_key": "write-authorization",
                    "entrypoint_family": "API", "transition": "request to write",
                    "suspected_failure": "write without permission", "principal": "caller",
                    "resource": "record", "sink": "write", "evidence": [
                        {"path": "src/app.py", "lines": "1", "claim": "Write candidate."}],
                }]},
                "analysis": {"candidate_id": "C-1", "principal": "caller", "resource": "record",
                    "authorization_basis": "entry check", "sink": "write", "trace": [
                        {"component": f"layer-{n}", "principal": "caller", "resource": "record",
                         "authorization": "entry check", "evidence": [
                            {"path": "src/app.py", "lines": "1", "claim": f"Trace {n}."}]}
                        for n in range(3)],
                    "evidence": [{"path": "src/app.py", "lines": "1", "claim": "Old analysis."}]},
                "validation_intent": {"positive_control": "authorized write", "negative_control": "unauthorized write",
                    "sensitive_effect": "local write", "expected_observation": "only authorized write"},
                "test_artifacts": [{"path": test_path, "purpose": "current test", "content": source}],
            }
            engine.save_round_checkpoint(state, discovery, rdir)
            analysis_path = rdir / "analysis.json"
            old_revision = json.loads(analysis_path.read_text())["analysis_revision"]
            plan_path = rdir / "test-plan.json"
            engine.save(plan_path, {"revision": 1,
                "analysis_sha256": hashlib.sha256(analysis_path.read_bytes()).hexdigest(),
                "test_artifacts": discovery["test_artifacts"]})
            executed_test = run / "tests/D1/round-01/attempt-01/test_access.py"
            executed_test.parent.mkdir(parents=True)
            executed_test.write_text(source)
            dynamic = {"round": 1, "attempt": 1, "results": [{
                "test_file": str(executed_test.relative_to(run)), "purpose": "current test",
                "exit_code": 1, "reported_test_count": 1, "stdout": "", "stderr": "",
            }]}
            revised = json.loads(json.dumps(discovery))
            revised["analysis"]["evidence"] = [
                {"path": "src/app.py", "lines": "1", "claim": "Revised analysis."}]
            calls = []

            def fake_codex(_run, _state, phase, _prompt):
                calls.append(phase)
                if phase == "dynamic-attempt-diagnosis-and-repair":
                    return {"diagnosis": "ANALYSIS_GAP", "reason": "missing authorization transition",
                            "missing_evidence": ["src/app.py:1"]}
                if phase == "source-analysis-revision":
                    return revised
                if phase == "test-generation-after-analysis-revision":
                    return {"test_artifacts": [{"path": test_path, "purpose": "revised test",
                                                "content": "print('revised test')\n"}]}
                raise AssertionError(f"Unexpected Codex phase: {phase}")

            with patch.object(engine, "call_codex", side_effect=fake_codex):
                engine.repair_failed_tests(run, state, discovery, dynamic)

            saved_analysis = json.loads(analysis_path.read_text())
            saved_plan = json.loads(plan_path.read_text())
            gap = json.loads((rdir / "analysis-gap.json").read_text())
            self.assertEqual(calls, ["dynamic-attempt-diagnosis-and-repair", "source-analysis-revision",
                                     "test-generation-after-analysis-revision"])
            self.assertNotEqual(saved_analysis["analysis_revision"], old_revision)
            self.assertEqual(saved_analysis["analysis"]["evidence"][0]["claim"], "Revised analysis.")
            self.assertEqual(gap["status"], "RESOLVED")
            self.assertEqual(saved_plan["revision"], 2)
            self.assertEqual(saved_plan["analysis_sha256"], hashlib.sha256(analysis_path.read_bytes()).hexdigest())
            self.assertEqual(saved_plan["test_artifacts"][0]["path"], test_path)
            self.assertEqual(saved_plan["test_artifacts"][0]["content"], "print('revised test')\n")
            resumed = json.loads(analysis_path.read_text())
            resumed["test_artifacts"] = saved_plan["test_artifacts"]
            engine.sync_round_test_artifacts(run, state, resumed, 1, rdir)
            self.assertEqual(resumed["test_artifacts"][0]["path"], test_path)
            self.assertEqual(resumed["test_artifacts"][0]["content"], "print('revised test')\n")
            self.assertFalse((rdir / "discovery.json").exists())


    def test_round_gap_repair_repeated_failure_block_and_manual_reopen(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run, target = root / "run", root / "target"
            run.mkdir()
            (target / "src").mkdir(parents=True)
            (target / "src/app.py").write_text("def write(): pass\n")
            evidence = lambda claim: [{"path": "src/app.py", "lines": "1", "claim": claim}]
            baseline = {"understanding": {"business_flow": "request to write",
                "authorization_model": "entry check", "trust_boundaries": ["request/sink"],
                "evidence": evidence("Request enters the write path.")},
                "surfaces": [{"entrypoint_family": "API", "transition": "request to write",
                    "evidence": evidence("API entry.")},
                    {"entrypoint_family": "worker", "transition": "job to write",
                    "evidence": evidence("Worker entry.")} ]}
            test_path = "tests/D1/round-01/source/test_01_access.py"
            old_source, new_source = "print('old test')\n", "print('revised test')\n"
            manual_source = "print('analyst correction')\n"
            package = {"understanding": baseline["understanding"],
                "discovery": {"surfaces": baseline["surfaces"], "candidates": [{
                    "candidate_id": "C-1", "constraint": "D1", "mechanism_key": "write-auth",
                    "entrypoint_family": "API", "transition": "request to write",
                    "suspected_failure": "write without permission", "principal": "caller",
                    "resource": "record", "sink": "write", "evidence": evidence("Candidate.")} ]},
                "analysis": {"candidate_id": "C-1", "principal": "caller", "resource": "record",
                    "authorization_basis": "entry check", "sink": "write", "trace": [
                        {"component": f"layer-{n}", "principal": "caller", "resource": "record",
                         "authorization": "entry check", "evidence": evidence(f"Trace {n}.")}
                        for n in range(3)], "evidence": evidence("Initial analysis.")},
                "validation_intent": {"positive_control": "authorized write",
                    "negative_control": "unauthorized write", "sensitive_effect": "local write",
                    "expected_observation": "authorization controls write"},
                "test_artifacts": [{"path": test_path, "purpose": "access control", "content": old_source}]}
            state = {"run_id": "gap-round-test", "project": "fixture", "constraints": ["D1"],
                "constraint_snapshot": {"D1": "id: D1\nname: Authorization"}, "target": str(target),
                "target_commit": "fixture-commit", "project_baseline": baseline,
                "current_constraint": "D1", "current_round": 1, "current_stage": None,
                "run_status": "CONTINUE", "constraint_cursor": 0, "rounds": [],
                "budget": {"rounds_started": 1, "max_rounds": 4, "codex_calls": 0,
                    "max_codex_calls": 10}, "round_stages": {},
                "constraint_states": {"D1": {"exploration_queue": [{"id": "E-1",
                    "question": "analyze write access", "boundary": "API", "priority": 80,
                    "status": "in_progress"}], "finding_queue": [], "coverage": {}, "rounds": [],
                    "fingerprints": [], "history_index": [], "deduplicated_candidates": [],
                    "discovered_candidates": {}, "rounds_started": 1, "current_round": 1,
                    "progress": engine.default_progress()}}}
            work = state["constraint_states"]["D1"]
            rdir = engine.round_directory(run, state, 1)
            rdir.mkdir(parents=True)
            engine.save_round_checkpoint(state, package, rdir)
            analysis_path = rdir / "analysis.json"
            engine.save(rdir / "test-plan.json", {"revision": 1,
                "analysis_sha256": hashlib.sha256(analysis_path.read_bytes()).hexdigest(),
                "test_artifacts": package["test_artifacts"]})
            self.assertTrue(engine.is_new_format_round(state, rdir))
            self.assertEqual(json.loads((rdir / "test-plan.json").read_text())["analysis_sha256"],
                             hashlib.sha256(analysis_path.read_bytes()).hexdigest())
            revised = json.loads(json.dumps(package))
            revised["analysis"]["evidence"] = evidence("Revised analysis covers authorization transition.")
            calls = []

            def fake_codex(_run, _state, phase, _prompt):
                calls.append(phase)
                if phase == "dynamic-attempt-diagnosis-and-repair":
                    return {"diagnosis": "ANALYSIS_GAP", "reason": "authorization transition missing",
                            "missing_evidence": ["src/app.py:1"]}
                if phase == "source-analysis-revision":
                    return revised
                if phase in ("test-generation", "test-generation-after-analysis-revision"):
                    return {"test_artifacts": [{"path": test_path, "purpose": "revised access control",
                                                "content": new_source}]}
                raise AssertionError(f"Unexpected Codex phase: {phase}")

            attempts = []
            def fake_runner(_run, _state, artifacts, round_no, attempt_no):
                attempts.append((attempt_no, artifacts[0]["content"]))
                snapshot = run / f"tests/D1/round-01/attempt-{attempt_no:02d}/test_access.py"
                snapshot.parent.mkdir(parents=True, exist_ok=True)
                snapshot.write_text(artifacts[0]["content"])
                current_source = run / artifacts[0]["path"]
                current_source.parent.mkdir(parents=True, exist_ok=True)
                current_source.write_text(artifacts[0]["content"])
                content_hash = hashlib.sha256(artifacts[0]["content"].encode()).hexdigest()
                passed = attempt_no == 3
                result = {"test_file": str(snapshot.relative_to(run)),
                    "source_test_file": artifacts[0]["path"], "test_sha256": content_hash,
                    "purpose": artifacts[0]["purpose"], "exit_code": 0 if passed else 1,
                    "reported_test_count": 1, "target_unchanged": True,
                    "control_observations": {"positive": passed, "negative": passed},
                    "control_effects": {"positive": "OBSERVED" if passed else "UNKNOWN",
                                         "negative": "BLOCKED" if passed else "UNKNOWN"},
                    "effect_marker_counts": {"positive": 1 if passed else 0,
                                              "negative": 1 if passed else 0},
                    "legacy_effect_contract": "per_control" if passed else "invalid",
                    "legacy_sensitive_effect": "MISSING", "runner_error": None,
                    "stdout": None, "stderr": None, "argv": ["fixture-runner"], "cwd": str(target)}
                return {"schema_version": 3, "project": "fixture", "round": round_no,
                    "constraint": "D1", "attempt": attempt_no, "results": [result],
                    "control_effects": {"positive": result["control_effects"]["positive"],
                                        "negative": result["control_effects"]["negative"]},
                    "evidence_valid": passed, "total_reported_tests": 1}

            review = {"candidate_id": "C-1", "classification": "UNVERIFIED",
                "defect_status": "UNVERIFIED", "security_status": "UNVERIFIED",
                "effect_observed": False, "positive_control_passed": True,
                "negative_control_passed": True, "positive_effect_observed": True,
                "negative_effect_observed": False, "negative_effect_blocked": True,
                "authorization_semantics": "The revised trace identifies the authorization transition.",
                "evidence": [{"path": "src/app.py", "lines": "1", "claim": "Review source."}],
                "dynamic_basis": "The second local attempt passed both controls.",
                "coverage_updates": [{"boundary": "API write", "status": "PARTIAL"}],
                "next_explorations": [{"question": "Inspect the worker path.", "boundary": "worker"}]}
            with patch.object(engine, "call_codex", side_effect=fake_codex), \
                 patch.object(engine, "run_tests", side_effect=fake_runner), \
                 patch.object(engine, "review_round", return_value=review):
                first = engine.run_round(run, state)
                self.assertEqual(first["dynamic_failed_constraint"], "D1")
                self.assertEqual(state["constraint_states"]["D1"]["current_round"], 1)
                second = engine.run_round(run, state)
                self.assertEqual(second["dynamic_failed_constraint"], "D1")
                self.assertEqual(work["exploration_queue"][0]["status"], "blocked")
                (run / test_path).write_text(manual_source)
                reopened = engine.reopen_blocked_dynamic_retries(run, state)
                self.assertEqual(len(reopened), 1)
                self.assertEqual(json.loads((rdir / "test-plan.json").read_text())[
                    "test_artifacts"][0]["content"], manual_source)
                third = engine.run_round(run, state)

            self.assertTrue(third)
            self.assertEqual(attempts, [(1, old_source), (2, new_source), (3, manual_source)])
            self.assertEqual(calls, ["dynamic-attempt-diagnosis-and-repair", "source-analysis-revision",
                                     "test-generation-after-analysis-revision"])
            self.assertEqual(work["rounds"][0]["dynamic_passed"], True)
            self.assertEqual(work["exploration_queue"][0]["status"], "explored")
            self.assertEqual(json.loads((rdir / "analysis-gap.json").read_text())["status"], "RESOLVED")
            self.assertEqual(json.loads((rdir / "test-plan.json").read_text())["test_artifacts"][0]["content"], manual_source)
            self.assertEqual(json.loads((rdir / "retry-state.json").read_text())["status"], "COMPLETED")
            self.assertTrue((rdir / "result.json").is_file())

    def test_identical_failures_block_then_import_manual_edit_on_reopen(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            rdir = run / "constraints/D1/round-01"
            rdir.mkdir(parents=True)
            test_path = "tests/D1/round-01/source/test_access.py"
            source = run / test_path
            source.parent.mkdir(parents=True)
            source.write_text("assert False  # original\n")
            engine.save(rdir / "test-plan.json", {"revision": 1, "test_artifacts": [{
                "path": test_path, "purpose": "authorization check", "content": source.read_text()}]})
            exploration = {"id": "E-1", "status": "in_progress", "question": "check access"}
            work = {"current_round": 1, "rounds_started": 1, "exploration_queue": [exploration],
                    "finding_queue": [], "coverage": {}, "rounds": [], "discovered_candidates": {},
                    "deduplicated_candidates": [], "progress": engine.default_progress()}
            state = {"run_id": "retry-test", "project": "fixture", "constraints": ["D1"],
                     "current_constraint": "D1", "current_round": 1, "run_status": "CONTINUE",
                     "budget": {"rounds_started": 1, "max_rounds": 3, "codex_calls": 0,
                                "max_codex_calls": 10}, "constraint_states": {"D1": work}}
            dynamic = {"constraint": "D1", "round": 1, "attempt": 1, "results": [{
                "source_test_file": test_path, "test_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                "test_file": test_path, "exit_code": 1, "reported_test_count": 1,
                "target_unchanged": True, "control_observations": {"positive": False, "negative": False},
                "control_effects": {"positive": "UNKNOWN", "negative": "UNKNOWN"},
                "effect_marker_counts": {"positive": 0, "negative": 0},
            }]}

            self.assertFalse(engine.record_dynamic_failure(run, state, rdir, exploration, dynamic))
            repeated = {**dynamic, "attempt": 2}
            self.assertTrue(engine.record_dynamic_failure(run, state, rdir, exploration, repeated))
            self.assertEqual(exploration["status"], "blocked")
            self.assertIsNone(work["current_round"])

            source.write_text("assert True  # analyst correction\n")
            reopened = engine.reopen_blocked_dynamic_retries(run, state)
            plan = json.loads((rdir / "test-plan.json").read_text())
            retry_state = json.loads((rdir / "retry-state.json").read_text())
            self.assertEqual(len(reopened), 1)
            self.assertEqual(exploration["status"], "in_progress")
            self.assertNotIn("retry_block", exploration)
            self.assertEqual(work["current_round"], 1)
            self.assertEqual(retry_state["status"], "REVIEW_RELEASED")
            self.assertEqual(plan["revision"], 2)
            self.assertEqual(plan["test_artifacts"][0]["content"], source.read_text())


if __name__ == "__main__":
    unittest.main()
