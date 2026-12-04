"""Behavioral tests for the read-only integrity CLI."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "file_integrity.py"


class FileIntegrityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "root"
        self.root.mkdir()
        (self.root / "a.txt").write_bytes(b"one\n")
        self.baseline = self.work / "baseline.json"

    def run_cli(self, action):
        return subprocess.run([sys.executable, str(SCRIPT), action, str(self.root),
                               str(self.baseline)], text=True, capture_output=True)

    def test_clean_baseline(self):
        self.assertEqual(self.run_cli("baseline").returncode, 0)
        checked = self.run_cli("check")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("0 changes", checked.stdout)

    def test_detect_modified_file(self):
        self.run_cli("baseline")
        (self.root / "a.txt").write_bytes(b"two\n")
        result = self.run_cli("check")
        self.assertEqual(result.returncode, 1)
        self.assertIn('MODIFIED "a.txt"', result.stdout)

    def test_detect_added_file(self):
        self.run_cli("baseline")
        (self.root / "b.txt").write_bytes(b"b")
        result = self.run_cli("check")
        self.assertEqual(result.returncode, 1)
        self.assertIn('ADDED "b.txt"', result.stdout)

    def test_detect_removed_file(self):
        self.run_cli("baseline")
        (self.root / "a.txt").unlink()
        result = self.run_cli("check")
        self.assertEqual(result.returncode, 1)
        self.assertIn('REMOVED "a.txt"', result.stdout)

    def test_manifest_inside_root_is_not_scanned(self):
        self.baseline = self.root / "baseline.json"
        self.assertEqual(self.run_cli("baseline").returncode, 0)
        files = json.loads(self.baseline.read_text())["files"]
        self.assertNotIn("baseline.json", files)
        self.assertEqual(self.run_cli("check").returncode, 0)

    def test_symlink_is_ignored(self):
        target = self.work / "outside.txt"
        target.write_bytes(b"other")
        (self.root / "link").symlink_to(target)
        self.assertEqual(self.run_cli("baseline").returncode, 0)
        self.assertEqual(self.run_cli("check").returncode, 0)
        self.assertNotIn("link", json.loads(self.baseline.read_text())["files"])

    def test_symlink_directory_is_ignored(self):
        outside = self.work / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("private")
        (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.run_cli("baseline").returncode, 0)
        self.assertEqual(self.run_cli("check").returncode, 0)

    def test_reject_traversal_in_baseline(self):
        self.baseline.write_text(json.dumps({"version": 1, "algorithm": "sha256", "files": {
            "../outside": {"sha256": "0" * 64, "size": 5}}}))
        result = self.run_cli("check")
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid baseline path", result.stderr)

    def test_reject_bad_checksum(self):
        self.baseline.write_text(json.dumps({"version": 1, "algorithm": "sha256", "files": {
            "a.txt": {"sha256": "garbage", "size": 4}}}))
        self.assertEqual(self.run_cli("check").returncode, 2)

    def test_reject_non_integer_version(self):
        for version in (True, 1.0, "1", None):
            with self.subTest(version=version):
                self.baseline.write_text(json.dumps({
                    "version": version, "algorithm": "sha256", "files": {}}))
                result = self.run_cli("check")
                self.assertEqual(result.returncode, 2)
                self.assertIn("unsupported baseline format", result.stderr)

    def test_missing_baseline(self):
        self.assertEqual(self.run_cli("check").returncode, 2)

    def test_nested_and_odd_filename(self):
        (self.root / "nested").mkdir()
        (self.root / "nested" / "space name\n.txt").write_bytes(b"hello")
        self.assertEqual(self.run_cli("baseline").returncode, 0)
        self.assertEqual(self.run_cli("check").returncode, 0)
        (self.root / "nested" / "space name\n.txt").write_bytes(b"changed")
        self.assertEqual(self.run_cli("check").returncode, 1)

    def test_reject_invalid_size_type(self):
        self.baseline.write_text(json.dumps({"version": 1, "algorithm": "sha256", "files": {
            "a.txt": {"sha256": "0" * 64, "size": True}}}))
        self.assertEqual(self.run_cli("check").returncode, 2)


    def test_reject_duplicate_manifest_keys(self):
        self.baseline.write_text(
            '{"version":1,"algorithm":"sha256","files":{},"files":{}}'
        )
        result = self.run_cli("check")
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_reject_duplicate_entry_keys(self):
        digest = "0" * 64
        self.baseline.write_text(
            '{"version":1,"algorithm":"sha256","files":{"a.txt":'
            '{"sha256":"' + digest + '","size":4,"size":5}}}'
        )
        result = self.run_cli("check")
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_walk_error_is_propagated(self):
        import runpy
        from unittest.mock import patch
        module = runpy.run_path(str(SCRIPT))

        def broken_walk(*args, **kwargs):
            kwargs["onerror"](PermissionError("denied"))
            return iter(())

        with patch("os.walk", side_effect=broken_walk):
            with self.assertRaises(PermissionError):
                module["scan"](self.root, self.baseline)


if __name__ == "__main__":
    unittest.main()
