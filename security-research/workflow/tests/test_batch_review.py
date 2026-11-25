import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import batch_review


class BatchReviewTests(unittest.TestCase):
    def test_e2e_retries_get_distinct_workspaces(self):
        with tempfile.TemporaryDirectory() as temp:
            first = batch_review.next_e2e_workspace(Path(temp), "D1:F-001")
            second = batch_review.next_e2e_workspace(Path(temp), "D1:F-001")
            self.assertNotEqual(first, second)
            self.assertEqual(first.name, "attempt-01")
            self.assertEqual(second.name, "attempt-02")

    def test_e2e_pytest_runner_exposes_machine_markers(self):
        profile = {"argv": ["-m", "pytest", "-q", "{test_file}"]}
        argv = batch_review.e2e_runner_argv(profile, {"test_file": "/tmp/test_e2e.py"})
        self.assertEqual(argv, ["-m", "pytest", "-q", "-s", "/tmp/test_e2e.py"])

    def test_e2e_disposition_separates_missing_effect_from_insufficient_review(self):
        self.assertEqual(batch_review.e2e_disposition(False, False, "UNVERIFIED"), "NOT_REPRODUCED")
        self.assertEqual(batch_review.e2e_disposition(True, False, "UNVERIFIED"), "INCOMPLETE")
        self.assertEqual(batch_review.e2e_disposition(True, True, "UNVERIFIED"), "INCOMPLETE")
        self.assertEqual(batch_review.e2e_disposition(True, True, "REJECTED"), "REJECTED")
        self.assertEqual(batch_review.e2e_disposition(True, True, "CONFIRMED"), "REPRODUCED")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.run = Path(self.temp.name) / "run"
        (self.run / "evidence").mkdir(parents=True)
        self.commit = "a" * 40
        findings = [
            {"id": "F-001", "status": "CONFIRMED", "mechanism_key": "m-a",
             "root_cause_key": "cause-a", "evidence": ["evidence/F-001.md"], "report": "report.md"},
            {"id": "F-002", "status": "CONFIRMED", "mechanism_key": "m-b",
             "root_cause_key": "cause-b", "evidence": ["evidence/F-002.md"]},
            {"id": "F-003", "status": "UNVERIFIED", "mechanism_key": "m-a",
             "root_cause_key": "cause-a", "evidence": ["evidence/F-003.md"]},
        ]
        for finding in findings:
            (self.run / finding["evidence"][0]).write_text(f"evidence for {finding['id']}\n")
        (self.run / "report.md").write_text("reviewable report\n")
        batch_review.write(self.run / "state.json", {
            "run_id": "test-run", "project": "fixture", "target_commit": self.commit,
            "constraint_states": {"D6": {"finding_queue": findings}},
        })
        self.manifest = batch_review.prepare(self.run)

    def tearDown(self):
        self.temp.cleanup()

    def write_input(self, name, items):
        path = self.run / name
        batch_review.write(path, {"items": items})
        return path

    def version_impact(self, latest_affected=None):
        return {
            "pinned_version": {"version": "1.0.0", "commit": self.commit,
                               "affected": True, "evidence": "Pinned source was reviewed."},
            "latest_supported_version": {"version": "1.1.0", "commit": "b" * 40,
                                         "affected": latest_affected,
                                         "evidence": "Latest source was reviewed."},
            "development_branch": {"revision": "main@" + "c" * 40,
                                    "affected": None,
                                    "evidence": "Development impact remains unknown."},
        }

    def test_version_labels_are_candidate_specific_and_not_root_cause_groups(self):
        manifest, _ = batch_review.load_manifest(self.run)
        self.assertNotIn("root_cause_clusters", manifest)
        self.assertNotIn("root_cause_clustering", manifest["stages"])

        versions = [
            {"batch_key": "D6:F-001", "version_status": "VERIFIED", "verified_commit": self.commit,
             "version_evidence": "Confirmed on the pinned run snapshot.", "labels": ["KNOWN_FIXED"],
             "version_impact": self.version_impact(False),
             "official_security_policy": "https://example.invalid/security", "policy_checked": True},
            {"batch_key": "D6:F-002", "version_status": "VERIFIED", "verified_commit": self.commit,
             "version_evidence": "Confirmed on the pinned run snapshot.", "labels": ["KNOWN_UNFIXED"],
             "version_impact": self.version_impact(True),
             "official_security_policy": "https://example.invalid/security", "policy_checked": True},
            {"batch_key": "D6:F-003", "version_status": "VERIFIED", "verified_commit": self.commit,
             "version_evidence": "Compared with the pinned run snapshot.", "labels": ["POTENTIAL_DUPLICATE"],
             "version_impact": self.version_impact(), "duplicate_of": "D6:F-001",
             "duplicate_evidence": "Same affected behavior and overlapping effect.",
             "official_security_policy": "https://example.invalid/security", "policy_checked": True},
        ]
        version_input = self.write_input("version-decisions.json", versions)
        batch_review.verify_versions(SimpleNamespace(run=self.run, input=version_input))
        manifest, _ = batch_review.load_manifest(self.run)
        labels = {x["batch_key"]: x["version_verification"]["labels"] for x in manifest["findings"]}
        self.assertEqual(labels["D6:F-001"], ["KNOWN_FIXED"])
        self.assertEqual(labels["D6:F-002"], ["KNOWN_UNFIXED"])
        self.assertEqual(labels["D6:F-003"], ["POTENTIAL_DUPLICATE"])

    def test_stage_prerequisites_and_version_label_requirements(self):
        with self.assertRaisesRegex(ValueError, "pinned-version impact and evidence"):
            batch_review.verify_versions(SimpleNamespace(
                run=self.run,
                input=self.write_input("premature-versions.json", [{
                    "batch_key": "D6:F-001", "version_status": "VERIFIED",
                    "verified_commit": self.commit, "version_evidence": "checked",
                    "labels": ["KNOWN_FIXED"],
                }]),
            ))
        bad = [{"batch_key": "D6:F-001", "version_status": "VERIFIED",
                "verified_commit": self.commit, "version_evidence": "checked",
                "labels": ["KNOWN_FIXED", "KNOWN_UNFIXED"]}]
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            batch_review.verify_versions(SimpleNamespace(
                run=self.run, input=self.write_input("bad-versions.json", bad)))

    def test_repeating_prepare_drops_legacy_cluster_state(self):
        manifest, path = batch_review.load_manifest(self.run)
        manifest["root_cause_clusters"] = [{"root_cause_key": "legacy"}]
        manifest["stages"]["root_cause_clustering"] = {"status": "COMPLETE"}
        batch_review.write(path, manifest)
        after = batch_review.prepare(self.run)
        self.assertNotIn("root_cause_clusters", after)
        self.assertNotIn("root_cause_clustering", after["stages"])

    def test_stage_snapshots_are_append_only(self):
        root = self.run / "batch-review"
        batch_review.write_stage_snapshot(root, "disclosure-review", {"attempt": 1})
        batch_review.write_stage_snapshot(root, "disclosure-review", {"attempt": 2})
        self.assertTrue((root / "disclosure-review-001.json").exists())
        self.assertTrue((root / "disclosure-review-002.json").exists())
        self.assertEqual(batch_review.read(root / "disclosure-review.json"), {"attempt": 2})

    def test_prepare_preserves_mining_report_and_poc_without_draft_stage(self):
        state_path = self.run / "state.json"
        state = batch_review.read(state_path)
        finding = state["constraint_states"]["D6"]["finding_queue"][0]
        finding["submission_report"] = "reports/confirmed/D6/F-001/submission-report.md"
        finding["poc"] = "reports/confirmed/D6/F-001/poc.py"
        batch_review.write(state_path, state)
        manifest = batch_review.prepare(self.run)
        row = next(x for x in manifest["findings"] if x["batch_key"] == "D6:F-001")
        self.assertEqual(row["submission_report"], finding["submission_report"])
        self.assertEqual(row["poc"], finding["poc"])
        self.assertNotIn("root_cause_key", row["source_finding"])
        self.assertFalse((self.run / "batch-review" / "evidence-review.input.example.json").exists())
        self.assertFalse((self.run / "batch-review" / "submission-reports.json").exists())

    def test_no_equivalent_review_uses_behavior_boundary_and_path_evidence(self):
        manifest, path = batch_review.load_manifest(self.run)
        manifest["disclosure_search"] = {"attempt": 1, "results": {
            "D6:F-001": {"public_search": {"search_complete": True}, "collection_errors": {}}}}
        batch_review.write(path, manifest)
        decision = {"batch_key": "D6:F-001", "decision": "NO_EQUIVALENT",
            "reviewer": "independent reviewer", "rationale": "No record covers this behavior.",
            "search_coverage": "CVE, GHSA, issues, PRs and fixes searched.",
            "differential_analysis": {"affected_behavior": "Unauthorized caller reaches the sink.",
                "security_boundary": "Workspace execution permission.",
                "execution_path": "API route to workflow service to sink.",
                "why_no_public_record_covers_it": "Reviewed records cover separate routes."}}
        decision_path = self.write_input("disclosure-decisions.json", [decision])
        batch_review.apply_disclosure_review(SimpleNamespace(run=self.run, input=decision_path))
        result, _ = batch_review.load_manifest(self.run)
        reviewed = next(x for x in result["findings"] if x["batch_key"] == "D6:F-001")
        self.assertEqual(reviewed["disclosure_review"]["decision"], "NO_EQUIVALENT")
        self.assertEqual(reviewed["disclosure_review"]["differential_analysis"],
                         decision["differential_analysis"])

    def test_disclosure_search_launches_one_read_only_codex_call_and_saves_attempt(self):
        state_path = self.run / "state.json"
        state = batch_review.read(state_path)
        state["target"] = "/tmp/dify"
        batch_review.write(state_path, state)
        public = {"search_complete": True, "queries": ["candidate mechanism"],
                  "sources": [{"url": "https://github.com/example/project/issues/1"}],
                  "search_scope": ["repository issues", "advisories", "fixes"],
                  "coverage_notes": ["All requested source families were checked."],
                  "failures": {}}

        def codex_call(command, **kwargs):
            output_path = Path(command[command.index("-o") + 1])
            output_path.write_text(json.dumps({"results": {
                key: {"public_search": public, "candidate_summary": "fixture"}
                for key in ("D6:F-001", "D6:F-002")}}))
            return SimpleNamespace(returncode=0)

        with patch.dict(batch_review.os.environ, {"AGENT_HUNT_CODEX": "fixture-codex"}), \
             patch.object(batch_review.subprocess, "run", side_effect=codex_call) as run:
            batch_review.search_disclosures(SimpleNamespace(run=self.run, repo="example/project"))

        run.assert_called_once()
        command = run.call_args.args[0]
        self.assertEqual(command[:2], ["fixture-codex", "exec"])
        self.assertIn("-s", command)
        self.assertEqual(command[command.index("-s") + 1], "read-only")
        manifest, _ = batch_review.load_manifest(self.run)
        self.assertEqual(manifest["stages"]["disclosure_search"]["status"], "COMPLETE")
        self.assertEqual(manifest["disclosure_search"]["results"]["D6:F-001"]["public_search"], public)
        attempts = list((self.run / "batch-review" / "disclosure-search-attempts").glob("attempt-*.codex.json"))
        self.assertEqual(len(attempts), 1)


if __name__ == "__main__":
    unittest.main()
