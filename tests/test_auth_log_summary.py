"""Exercise the offline authentication CLI through its public interface."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.auth_log_summary import Tests as AuthSummaryUnitTests

CLI = Path(__file__).resolve().parents[1] / "tools" / "auth_log_summary.py"


class AuthSummaryCLI(unittest.TestCase):
    def run_log(self, contents, threshold=2):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(contents, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(CLI), str(path), "--threshold", str(threshold)],
                capture_output=True, text=True, timeout=10,
            )

    def test_alert_exit_and_json(self):
        row = json.dumps({"event": "login_failed", "source": "192.0.2.1"})
        result = self.run_log(row + "\n" + row + "\n")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout),
                         [{"source": "192.0.2.1", "failures": 2}])

    def test_clean_exit(self):
        result = self.run_log('{"event":"login_ok"}\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [])

    def test_invalid_line_does_not_echo_input(self):
        result = self.run_log('\nnot-json-private-marker\n')
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("line 2", result.stderr)
        self.assertNotIn("private-marker", result.stderr)

    def test_invalid_threshold(self):
        result = self.run_log("", threshold=0)
        self.assertEqual(result.returncode, 2)
        self.assertIn("threshold must be positive", result.stderr)


if __name__ == "__main__":
    unittest.main()
