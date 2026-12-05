"""Deterministic tests for file replacement and mutation detection."""
import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools" / "file_integrity.py"))
file_hash = MODULE["file_hash"]


class IntegrityRaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "sample"
        self.path.write_bytes(b"original")

    def test_hash_and_size(self):
        self.assertEqual(file_hash(self.path), {
            "sha256": hashlib.sha256(b"original").hexdigest(), "size": 8})

    def test_replacement_before_open(self):
        original_open = os.open
        replacement = self.path.with_name("replacement")
        replacement.write_bytes(b"replacement")

        def replace_then_open(path, flags):
            os.replace(replacement, path)
            return original_open(path, flags)

        with patch("os.open", side_effect=replace_then_open):
            with self.assertRaisesRegex(ValueError, "replaced"):
                file_hash(self.path)

    def test_mutation_during_hash(self):
        original_fstat = os.fstat
        calls = 0

        def mutate_then_stat(fd):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.path.write_bytes(b"longer content")
            return original_fstat(fd)

        with patch("os.fstat", side_effect=mutate_then_stat):
            with self.assertRaisesRegex(ValueError, "changed"):
                file_hash(self.path)

    def test_directory_rejected(self):
        with self.assertRaisesRegex(ValueError, "regular file"):
            file_hash(self.path.parent)


if __name__ == "__main__":
    unittest.main()
