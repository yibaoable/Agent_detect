import sys
import hashlib
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.submission_qa import (checkpoint_status, validate_e2e_result,
                                   validate_policy, validate_qa_decision,
                                   validate_submission_package)
from scripts.test_runner import (SUBMISSION_POC_MARKERS, run_submission_poc,
                                 sandbox_local_network)


class SubmissionQATests(unittest.TestCase):
    @staticmethod
    def simulated_sandbox(command):
        return command, {"status": "ENFORCED", "backend": "test-fixture",
                         "network": "loopback-only"}

    def setUp(self):
        self.policy = {
            "status": "VERIFIED", "checked_at": "2026-11-19T00:00:00Z",
            "sources": ["https://github.com/example/project/security/policy"],
            "reporting_channel": {"status": "OPEN", "url": "https://example.invalid/report"},
            "template_status": "VERIFIED_TEMPLATE",
            "required_sections": ["Summary", "Steps to Reproduce", "Impact", "Affected Versions"],
            "attachments_supported": False,
        }
        self.poc = {"content": "print('synthetic local sink observed')\n"}
        self.evidence = [
            {"claim": "authorization is checked", "permalink": f"https://github.com/example/project/blob/{'a' * 40}/src/auth.py#L10-L12"},
            {"claim": "sink receives request", "permalink": f"https://github.com/example/project/blob/{'a' * 40}/src/sink.py#L20-L25"},
        ]
        self.report = f"""# Summary
Finding summary.
## Steps to Reproduce
### Environment
Python 3.
### Setup
Create synthetic user.
### Run
python poc.py
### Expected Result
Local sink records the request.
### Cleanup
Remove temporary files.
## Impact
Unauthorized synthetic effect.
## Affected Versions
Commit abc123.
## PoC
```python
print('synthetic local sink observed')
```
Source A https://github.com/example/project/blob/{'a' * 40}/src/auth.py#L10-L12
Source B https://github.com/example/project/blob/{'a' * 40}/src/sink.py#L20-L25
"""

    def errors(self, report=None, poc=None, policy=None, evidence=None, attachments=None,
               expected_commit=None):
        return validate_submission_package(report if report is not None else self.report,
            poc if poc is not None else self.poc, policy if policy is not None else self.policy,
            evidence if evidence is not None else self.evidence, attachments=attachments,
            expected_commit=expected_commit)

    def test_accepts_complete_portable_submission_package(self):
        self.assertEqual(self.errors(), [])

    def test_e2e_failure_is_not_a_submission_gate_pass(self):
        spec = {"entrypoint": "POST /api/run", "principal": "unauthorized local user",
                "authorization_boundary": "workspace ownership", "sink": "fake local sink",
                "execution_chain": ["route", "service", "sink"], "sink_is_local_fake": True,
                "environment": "isolated app", "setup": "seed two users", "run_command": "pytest", 
                "expected_observation": "sink marker", "cleanup": "delete workspace"}
        self.assertTrue(validate_e2e_result(spec, {"evidence_valid": False, "results": []}, "."))

    def test_e2e_requires_a_real_effect_and_complete_artifact_checkpoint(self):
        with tempfile.TemporaryDirectory() as root:
            artifact = Path(root) / "test.txt"
            artifact.write_text("test")
            (Path(root) / "out.txt").write_text("output")
            (Path(root) / "err.txt").write_text("")
            test_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
            spec = {"entrypoint": "POST /api/run", "principal": "unauthorized local user",
                    "authorization_boundary": "workspace ownership", "sink": "fake local sink",
                    "execution_chain": ["route", "service", "sink"], "sink_is_local_fake": True,
                    "environment": "isolated app", "setup": "seed two users", "run_command": "pytest",
                    "expected_observation": "sink marker", "cleanup": "delete workspace"}
            result = {"evidence_valid": True, "network_isolation": {"status": "ENFORCED"}, "results": [{
                "exit_code": 0, "reported_test_count": 1, "target_unchanged": True,
                "control_observations": {"positive": True, "negative": True},
                "control_effects": {"positive": "OBSERVED", "negative": "BLOCKED"},
                "test_file": "test.txt", "source_test_file": "test.txt", "test_sha256": test_hash,
                "stdout": "out.txt", "stderr": "err.txt"}]}
            errors = validate_e2e_result(spec, result, root)
            self.assertTrue(any("unauthorized negative sink effect" in x for x in errors))

    def test_rejects_missing_poc_source(self):
        errors = self.errors(poc={})
        self.assertTrue(any("standalone PoC" in error for error in errors))

    def test_rejects_absolute_and_internal_path_leaks(self):
        errors = self.errors(report=self.report + "\nLocal: /Users/researcher/work/test.py\n")
        self.assertTrue(any("local or workflow-internal" in error for error in errors))

    def test_accepts_pinned_permalink_with_app_repository_path(self):
        old = self.evidence[0]["permalink"]
        public_path = f"https://github.com/example/project/blob/{'a' * 40}/web/app/components/tools.tsx#L10-L12"
        evidence = [{**self.evidence[0], "permalink": public_path}, self.evidence[1]]
        report = self.report.replace(old, public_path)
        self.assertEqual(self.errors(report=report, evidence=evidence), [])

    def test_rejects_container_and_relative_workspace_paths(self):
        errors = self.errors(report=self.report + "\nLocal: /root/workspace/run/poc.py\n")
        self.assertTrue(any("local or workflow-internal" in error for error in errors))
        errors = self.errors(report=self.report + "\n[logs](../scratch/run.log)\n")
        self.assertTrue(any("local or workflow-internal" in error for error in errors))

    def test_rejects_local_path_embedded_in_poc_source(self):
        poc = {"content": "print('/Users/researcher/private/setup.py')"}
        errors = self.errors(poc=poc)
        self.assertTrue(any("PoC contains a local" in error for error in errors))

    def test_poc_environment_variables_must_be_explained_in_report(self):
        poc = {"content": "print('AGENT_HUNT_TARGET_ROOT')"}
        report = self.report + "\n```python\nprint('AGENT_HUNT_TARGET_ROOT')\n```\n"
        errors = self.errors(report=report, poc=poc)
        self.assertTrue(any("explain how to set AGENT_HUNT_TARGET_ROOT" in error for error in errors))

    def test_rejects_invalid_submission_link(self):
        errors = self.errors(report=self.report + "\n[private log](file:///tmp/run.log)\n")
        self.assertTrue(any("non-public or invalid link" in error for error in errors))

    def test_accepts_self_contained_section_anchor(self):
        self.assertEqual(self.errors(report=self.report + "\n[Jump to impact](#impact)\n"), [])

    def test_closed_or_unverified_official_policy_blocks_submission(self):
        closed = {**self.policy, "reporting_channel": {"status": "CLOSED", "url": "https://example.invalid"}}
        self.assertTrue(any("channel is closed" in error for error in validate_policy(closed)))
        unverified = {**self.policy, "template_status": "UNVERIFIED"}
        self.assertTrue(any("template status is unverified" in error for error in validate_policy(unverified)))

    def test_rejects_unavailable_required_attachment(self):
        policy = {**self.policy, "attachments_supported": True}
        errors = self.errors(policy=policy, attachments=[{"name": "poc.py"}])
        self.assertTrue(any("attachment is unavailable" in error for error in errors))

    def test_rejects_official_template_field_mismatch(self):
        policy = {**self.policy, "required_sections": self.policy["required_sections"] + ["Disclosure Timeline"]}
        errors = self.errors(policy=policy)
        self.assertTrue(any("Disclosure Timeline" in error for error in errors))

    def test_rejects_report_with_insufficient_source_evidence(self):
        errors = self.errors(evidence=self.evidence[:1])
        self.assertTrue(any("fewer than two" in error for error in errors))

    def test_source_evidence_must_use_exact_full_target_commit(self):
        self.assertEqual(self.errors(expected_commit="a" * 40), [])
        errors = self.errors(expected_commit="b" * 40)
        self.assertTrue(any("reviewed target commit" in error for error in errors))
        branch_evidence = [{**self.evidence[0],
            "permalink": "https://github.com/example/project/blob/main/src/auth.py"},
            self.evidence[1]]
        errors = self.errors(evidence=branch_evidence)
        self.assertTrue(any("full commit SHA" in error for error in errors))

    def test_source_evidence_must_be_cited_in_the_submission_report(self):
        report = self.report.replace(self.evidence[1]["permalink"], "")
        errors = self.errors(report=report)
        self.assertTrue(any("missing from submission-report.md" in error for error in errors))

    def test_interrupted_checkpoint_resumes_and_preserves_attempts(self):
        old = {"status": "RUNNING", "resume_stage": "REPORT_GENERATION",
               "attempts": [{"stage": "E2E", "status": "FAILED"}], "rework_used": 1}
        recovered = checkpoint_status(old)
        self.assertEqual(recovered["status"], "REPORT_GENERATION")
        self.assertEqual(len(recovered["attempts"]), 1)
        self.assertEqual(recovered["rework_used"], 1)

    def test_report_qa_can_route_missing_source_semantics_to_source_analysis(self):
        decision = {"report_qa": {"status": "REWORK_REQUIRED", "blockers": ["route guard is not traced"]},
            "submission_qa": {"status": "REWORK_REQUIRED", "blockers": ["source evidence is incomplete"]},
            "rework_stage": "SOURCE_ANALYSIS", "missing_evidence": ["authorization check implementation"],
            "reviewer_basis": "Reviewed route, controller and source links."}
        self.assertEqual(validate_qa_decision(decision), [])
        decision["missing_evidence"] = []
        self.assertTrue(any("missing_evidence" in error for error in validate_qa_decision(decision)))

    def test_submission_poc_runs_from_fresh_workspace_and_checks_all_markers(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp) / "run"
            target = run / "target"
            report = run / "reports" / "poc.py"
            target.mkdir(parents=True)
            report.parent.mkdir(parents=True)
            (target / "source.txt").write_text("pinned source")
            report.write_text("\n".join(f"print({marker!r})" for marker in SUBMISSION_POC_MARKERS))
            state = {"current_constraint": "D1", "current_round": 3,
                     "target": str(target), "target_commit": "a" * 40}
            result = run_submission_poc(run, state, report, 1,
                lambda path: hashlib.sha256((path / "source.txt").read_bytes()).hexdigest(),
                python_executable=sys.executable, sandbox_builder=self.simulated_sandbox)
            self.assertEqual(result["status"], "PASSED")
            self.assertEqual(result["poc_sha256_before"], result["poc_sha256_after"])
            self.assertEqual(result["marker_counts"], {marker: 1 for marker in SUBMISSION_POC_MARKERS})
            self.assertTrue((run / result["executed_copy"]).is_file())

    def test_submission_poc_rejects_missing_reproduction_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp) / "run"
            target = run / "target"
            report = run / "reports" / "poc.py"
            target.mkdir(parents=True)
            report.parent.mkdir(parents=True)
            (target / "source.txt").write_text("pinned source")
            report.write_text("print('AGENT_HUNT:POSITIVE_CONTROL=PASS')\n")
            state = {"current_constraint": "D1", "current_round": 1,
                     "target": str(target), "target_commit": "a" * 40}
            result = run_submission_poc(run, state, report, 1,
                lambda path: hashlib.sha256((path / "source.txt").read_bytes()).hexdigest(),
                python_executable=sys.executable, sandbox_builder=self.simulated_sandbox)
            self.assertEqual(result["status"], "FAILED")
            self.assertTrue(any("VULNERABILITY_REPRODUCED" in error for error in result["errors"]))

    def test_submission_poc_rejects_blocked_or_ambiguous_effect_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp) / "run"
            target = run / "target"
            report = run / "reports" / "poc.py"
            target.mkdir(parents=True)
            report.parent.mkdir(parents=True)
            (target / "source.txt").write_text("pinned source")
            source = []
            for marker in SUBMISSION_POC_MARKERS:
                if marker.startswith("AGENT_HUNT:NEGATIVE_SENSITIVE_EFFECT="):
                    source.extend((f"print({marker!r})",
                                   "print('AGENT_HUNT:NEGATIVE_SENSITIVE_EFFECT=BLOCKED')"))
                else:
                    source.append(f"print({marker!r})")
            report.write_text("\n".join(source) + "\n")
            state = {"current_constraint": "D1", "current_round": 1,
                     "target": str(target), "target_commit": "a" * 40}
            result = run_submission_poc(run, state, report, 1,
                lambda path: hashlib.sha256((path / "source.txt").read_bytes()).hexdigest(),
                python_executable=sys.executable, sandbox_builder=self.simulated_sandbox)
            self.assertEqual(result["status"], "FAILED")
            self.assertEqual(result["effect_marker_counts"]["NEGATIVE"],
                             {"OBSERVED": 1, "BLOCKED": 1})
            self.assertTrue(any("exactly one negative" in error for error in result["errors"]))

    def test_network_sandbox_allows_only_loopback_and_fails_closed_off_macos(self):
        with patch("scripts.test_runner.sys.platform", "darwin"), \
             patch("scripts.test_runner.shutil.which", return_value="/usr/bin/sandbox-exec"):
            command, isolation = sandbox_local_network(["python3", "poc.py"])
        self.assertEqual(isolation["status"], "ENFORCED")
        self.assertIn("(deny network-outbound)", command[2])
        self.assertIn("(deny network-inbound)", command[2])
        self.assertIn('(remote ip "localhost:*")', command[2])
        self.assertIn('(local ip "localhost:*")', command[2])
        with patch("scripts.test_runner.sys.platform", "linux"):
            with self.assertRaisesRegex(RuntimeError, "unavailable on linux"):
                sandbox_local_network(["python3", "poc.py"])


if __name__ == "__main__":
    unittest.main()
