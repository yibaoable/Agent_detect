import json
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import engine, test_runner
from scripts.test_runner import SUBMISSION_POC_MARKERS


class ExternalReworkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.run = Path(self.temp.name)
        self.state = {
            "run_id": "rework-test", "run_status": "CONTINUE", "project": "fixture",
            "current_constraint": None, "current_round": None,
            "budget": {"rounds_started": 1},
            "constraint_states": {"D1": {
                "finding_queue": [{"id": "F-1", "constraint": "D1", "status": "CONFIRMED",
                    "submission_workflow": {"round": 1, "e2e_attempts": 2,
                        "max_e2e_attempts": 2, "rework_used": 0, "max_rework_attempts": 2}}],
                "exploration_queue": [],
            }},
        }
        self.rdir = self.run / "constraints" / "D1" / "round-01"
        self.rdir.mkdir(parents=True)
        engine.save(self.rdir / "submission-workflow.json",
            self.state["constraint_states"]["D1"]["finding_queue"][0]["submission_workflow"])
        review = self.run / "batch-review"
        review.mkdir()
        engine.save(review / "rework-requests.json", {"items": [{
            "request_id": "D1:F-1:001", "batch_key": "D1:F-1", "candidate_id": "F-1",
            "constraint": "D1", "status": "OPEN", "rework_stage": "E2E",
            "reason": "The submitted request did not traverse the service route.",
            "missing_evidence": ["HTTP response from the local application route"],
        }]})

    def tearDown(self):
        self.temp.cleanup()

    def test_e2e_rework_reopens_checkpoint_with_bounded_extra_attempt(self):
        queued = engine.ingest_rework_requests(self.run, self.state)
        self.assertEqual(queued, 1)
        checkpoint = json.loads((self.rdir / "submission-workflow.json").read_text())
        request = json.loads((self.run / "batch-review" / "rework-requests.json").read_text())["items"][0]
        self.assertEqual(checkpoint["status"], "E2E_PENDING")
        self.assertEqual(checkpoint["e2e_attempts"], 2)
        self.assertEqual(checkpoint["max_e2e_attempts"], 3)
        self.assertEqual(checkpoint["rework_used"], 1)
        self.assertEqual(request["status"], "IN_PROGRESS")

    def test_source_analysis_rework_returns_to_exploration_queue(self):
        request_path = self.run / "batch-review" / "rework-requests.json"
        payload = json.loads(request_path.read_text())
        payload["items"][0]["rework_stage"] = "SOURCE_ANALYSIS"
        engine.save(request_path, payload)
        queued = engine.ingest_rework_requests(self.run, self.state)
        exploration = self.state["constraint_states"]["D1"]["exploration_queue"][0]
        self.assertEqual(queued, 1)
        self.assertEqual(exploration["kind"], "external_rework")
        self.assertEqual(exploration["candidate_id"], "F-1")
        self.assertIn("HTTP response", exploration["question"])

    def test_report_qa_source_gap_requeues_candidate_and_drops_old_dedup_key(self):
        candidate = {"candidate_id": "F-1", "mechanism_key": "m1"}
        old_fingerprint = engine.fingerprint("fixture", "D1", candidate)
        self.state["project"] = "fixture"
        self.state["constraint_states"]["D1"]["fingerprints"] = [old_fingerprint]
        finding = self.state["constraint_states"]["D1"]["finding_queue"][0]
        added, _ = engine.queue_source_reanalysis(self.run, self.state, "D1", "F-1",
            "The authorization branch was not traced.", ["production guard evidence"],
            candidate=candidate, finding=finding, request_id="qa-F-1-1")
        self.assertEqual(added, 1)
        self.assertEqual(self.state["constraint_states"]["D1"]["fingerprints"], [])
        self.assertEqual(finding["lifecycle_status"], "REWORK_REQUIRED")
        self.assertEqual(finding["submission_workflow"]["rework_stage"], "SOURCE_ANALYSIS")
        self.assertEqual(self.state["constraint_states"]["D1"]["exploration_queue"][0]["candidate_id"], "F-1")

    def test_codex_design_failure_is_checkpointed_as_blocked(self):
        state = {"current_constraint": "D1", "current_round": 1, "project": "fixture",
            "target": str(self.run), "target_commit": "a" * 40,
            "budget": {"codex_calls": 0, "max_codex_calls": 2}}
        rdir = self.run / "constraints" / "D1" / "round-01"
        engine.save(rdir / "submission-workflow.json", {"status": "E2E_PENDING",
            "attempts": [], "e2e_attempts": 0, "max_e2e_attempts": 2,
            "rework_used": 0, "max_rework_attempts": 2})
        with patch.object(engine, "validate_review", return_value=[]), \
             patch.object(engine, "call_codex", side_effect=engine.CodexCallError(
                 "Codex was blocked", output_path=self.run / "out.json",
                 stderr_path=self.run / "logs" / "e2e.stderr")):
            result = engine.run_confirmed_candidate_pipeline(self.run, state, rdir,
                {"candidate": {"candidate_id": "F-1"}}, {}, {"candidate_id": "F-1",
                    "classification": "CONFIRMED"})
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["blocked_stage"], "E2E")
        self.assertTrue(result["attempts"][-1]["stderr"].endswith("e2e.stderr"))

    def test_late_codex_call_failure_preserves_stage_and_resume_checkpoint(self):
        stderr = self.run / "logs" / "submission-report-generation.stderr"
        checkpoint = {"status": "RUNNING", "attempts": [], "rework_used": 1}
        error = engine.CodexCallError("Codex output could not be parsed",
            output_path=self.run / "out.json", stderr_path=stderr)
        result = engine.block_submission_call(self.run, {}, self.rdir / "submission-workflow.json",
            checkpoint, "REPORT_GENERATION", "REPORT_GENERATION_PENDING", error)
        saved = json.loads((self.rdir / "submission-workflow.json").read_text())
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(saved["blocked_stage"], "REPORT_GENERATION")
        self.assertEqual(saved["resume_stage"], "REPORT_GENERATION_PENDING")
        self.assertEqual(saved["attempts"][0]["stderr"], "logs/submission-report-generation.stderr")

    def test_confirmed_pipeline_executes_report_poc_before_submission_ready(self):
        target = self.run / "target"
        target.mkdir()
        (target / "app.py").write_text("pass\n")
        subprocess.run(["git", "init", "-q"], cwd=target, check=True)
        subprocess.run(["git", "config", "user.name", "Workflow Test"], cwd=target, check=True)
        subprocess.run(["git", "config", "user.email", "workflow-test@example.invalid"], cwd=target, check=True)
        subprocess.run(["git", "add", "app.py"], cwd=target, check=True)
        subprocess.run(["git", "commit", "-qm", "fixture"], cwd=target, check=True)
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=target, check=True,
                                text=True, capture_output=True).stdout.strip()
        config = self.run / "workflow" / "config"
        config.mkdir(parents=True)
        engine.save(config / "submission-policies.json", {"max_age_days": 30, "projects": {}})
        (self.run / "shared").mkdir()
        policy = {"status": "VERIFIED", "checked_at": "2026-11-19T00:00:00Z",
            "sources": ["https://github.com/langflow-ai/langflow/security/policy"],
            "reporting_channel": {"status": "OPEN", "url": "https://example.invalid/report"},
            "template_status": "VERIFIED_TEMPLATE",
            "required_sections": ["Summary", "Steps to Reproduce", "Impact", "Affected Versions"],
            "attachments_supported": False}
        poc_source = "\n".join(f"print({marker!r})" for marker in SUBMISSION_POC_MARKERS) + "\n"
        invalid_poc_source = "\n".join(f"print({marker!r})" for marker in SUBMISSION_POC_MARKERS
            if "VULNERABILITY_REPRODUCED" not in marker) + "\n"

        def report_for(source):
            return f"""# Summary
Unauthorized caller triggers the synthetic sink.
## Steps to Reproduce
### Environment
Python 3.
### Setup
Use two synthetic principals.
### Run
python3 poc.py
### Expected Result
The local sink records the unauthorized effect.
### Cleanup
Stop the local application and remove scratch data.
## Impact
An unauthorized local principal reaches the sensitive sink.
## Affected Versions
The tested source commit is `{commit}`.
## PoC
```python
{source.rstrip()}
```
Source A: https://github.com/langflow-ai/langflow/blob/{commit}/src/a.py#L1-L2
Source B: https://github.com/langflow-ai/langflow/blob/{commit}/src/b.py#L3-L4
"""
        qa = {"report_qa": {"status": "PASS", "blockers": []},
              "submission_qa": {"status": "PASS", "blockers": []},
              "rework_stage": "NONE", "reviewer_basis": "Compared source and runner evidence."}

        generation_calls = 0

        def codex(_run, _state, phase, *_args, **_kwargs):
            nonlocal generation_calls
            if phase == "submission-policy-research":
                return {"policy": policy}
            if phase == "submission-report-generation":
                generation_calls += 1
                source = invalid_poc_source if generation_calls == 1 else poc_source
                return {"internal_report": "Internal evidence.", "submission_report": report_for(source),
                        "poc": {"name": "poc.py", "language": "python", "content": source}}
            if phase == "submission-report-qa":
                return qa
            raise AssertionError(f"unexpected Codex phase: {phase}")

        state = {"current_constraint": "D1", "current_round": 1, "project": "langflow",
            "target": str(target), "target_commit": commit, "run_id": "integration-test"}
        rdir = self.run / "constraints" / "D1" / "round-01"
        engine.save(rdir / "submission-workflow.json", {"status": "POLICY_PENDING",
            "attempts": [], "e2e_attempts": 1, "max_e2e_attempts": 2,
            "rework_used": 0, "max_rework_attempts": 2,
            "round": 1, "last_e2e": "e2e-validation-01.json"})
        engine.save(rdir / "e2e-validation-01.json", {"status": "PASSED"})
        review = {"candidate_id": "F-1", "classification": "CONFIRMED", "evidence": [
            {"path": "src/a.py", "lines": "1-2", "claim": "The route accepts the principal."},
            {"path": "src/b.py", "lines": "3-4", "claim": "The service reaches the sink."}]}
        with patch.object(engine, "BASE", self.run / "workflow"), \
             patch.object(test_runner, "sandbox_local_network", side_effect=lambda command:
                 (command, {"status": "ENFORCED", "backend": "test-fixture",
                            "network": "loopback-only"})), \
             patch.object(engine, "call_codex", side_effect=codex):
            result = engine.run_confirmed_candidate_pipeline(self.run, state, rdir,
                {"discovery": {}}, {}, review)
        self.assertEqual(result["status"], "SUBMISSION_READY")
        execution = json.loads((rdir / "submission-poc-attempt-01.json").read_text())
        self.assertEqual(execution["status"], "FAILED")
        final_execution = json.loads((rdir / "submission-poc-attempt-02.json").read_text())
        self.assertEqual(final_execution["status"], "PASSED")
        self.assertEqual(generation_calls, 2)
        self.assertTrue(execution["target_unchanged"])
        self.assertEqual(result["submission_qa_status"], "PASS")

