import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_batch_review_index as review_index


class BatchReviewIndexTests(unittest.TestCase):
    def test_index_uses_live_manifest_and_reports_candidate_state_without_root_grouping(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "runs" / "r1"
            review = run / "batch-review"
            review.mkdir(parents=True)
            (run / "reports").mkdir()
            (run / "reports" / "submission.md").write_text("report")
            (run / "reports" / "poc.py").write_text("print('ok')")
            (review / "manifest.json").write_text(json.dumps({
                "run_id": "r1", "project": "fixture", "stages": {"disclosure_search": {"status": "COMPLETE"}},
                "disclosure_search": {"results": {"D1:F1": {"public_search": {"search_complete": True}}}},
                "findings": [{"batch_key": "D1:F1", "id": "F1", "constraint": "D1",
                    "status": "CONFIRMED", "lifecycle_status": "SUBMISSION_READY",
                    "submission_report": "reports/submission.md", "poc": "reports/poc.py",
                    "version_verification": {"version_impact": {
                        "pinned_version": {"affected": True},
                        "latest_supported_version": {"affected": False},
                    }},
                    "disclosure_review": {"decision": "NO_EQUIVALENT"}}],
            }))
            output = root / "reviews"
            with patch.object(review_index, "RUNS", root / "runs"), patch.object(review_index, "OUT", output):
                review_index.main()
            payload = json.loads((output / "confirmed-batch-review-index.json").read_text())
            row = payload["findings"][0]
            self.assertEqual(payload["count"], 1)
            self.assertTrue(row["submission_report"]["exists"])
            self.assertTrue(row["poc"]["exists"])
            self.assertEqual(row["version_impact"]["development_branch"], None)
            self.assertNotIn("root_cause", row)


if __name__ == "__main__":
    unittest.main()
