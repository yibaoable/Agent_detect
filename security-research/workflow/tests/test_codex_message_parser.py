import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.workflow_utils import parse_message


class CodexMessageParserTests(unittest.TestCase):
    def test_recovers_only_duplicate_trailing_artifact_closer(self):
        expected = {"test_artifacts": [{"path": "tests/example.py", "content": "print('ok')"}]}
        valid = json.dumps(expected)
        malformed = valid.replace('"}]}', '"}"}]}', 1)
        self.assertNotEqual(valid, malformed)
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "response.json"
            artifact.write_text(malformed)
            self.assertEqual(parse_message(artifact), expected)

    def test_does_not_recover_unrelated_malformed_response(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "response.json"
            artifact.write_text('{"test_artifacts": [ }')
            with self.assertRaises(json.JSONDecodeError):
                parse_message(artifact)


if __name__ == "__main__":
    unittest.main()
