# Security Toolkit

Working, auditable defensive Python security utilities with automated regression tests.

## File Integrity Monitor

[`tools/file_integrity.py`](tools/file_integrity.py) creates SHA-256 baselines and compares them against subsequent directory snapshots, reporting **ADDED**, **REMOVED**, and **MODIFIED** files. This is a read-only scanner; the `baseline` action writes only the baseline JSON.

Features: Python 3.9+ standard library only; deterministic JSON output; symlinks skipped; filenames safely escaped for terminal display; baseline excluded when inside the scanned tree; input validation and nonzero exit codes.

```bash
mkdir -p /tmp/security-toolkit-demo
printf 'hello\n' > /tmp/security-toolkit-demo/example.txt
python3 tools/file_integrity.py baseline /tmp/security-toolkit-demo /tmp/security-baseline.json
python3 tools/file_integrity.py check /tmp/security-toolkit-demo /tmp/security-baseline.json
printf 'changed\n' > /tmp/security-toolkit-demo/example.txt
python3 tools/file_integrity.py check /tmp/security-toolkit-demo /tmp/security-baseline.json
python3 -m unittest discover -s tests -v
```

Exit status: **0** clean/success, **1** changes detected, **2** invalid input or I/O error. Do not use this tool for systems you do not own or have permission to inspect.

**Security limitations:** A SHA-256 manifest is not an authenticated baseline; protect the manifest from modification. This educational tool is not a production endpoint agent, does not continuously monitor the filesystem, does not prevent changes, and is not race-free if files are modified during scanning.

## Tests and automation

- [12 regression tests](tests/test_file_integrity.py) for changes, invalid input, unusual filenames, and symlinks.
- [GitHub Actions workflow](.github/workflows/tests.yml) runs the tests across Python 3.9, 3.11, and 3.13.

## Roadmap

- [x] File integrity change detector with standard-library tests
- [ ] Linux security configuration auditor
- [ ] Synthetic security-log analyzer
- [ ] Local connection inspector
- [ ] Machine-readable combined reporting
