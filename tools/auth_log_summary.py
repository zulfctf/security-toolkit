"""Summarize failed authentication events from a local JSON Lines file.

Usage: python3 tools/auth_log_summary.py FILE --threshold 5
       python3 tools/auth_log_summary.py --self-test
Each line: {"event":"login_failed","source":"192.0.2.1"}
Reports sources with at least threshold failures in the supplied file.
No timestamps/windowing, network requests or raw log output.
Exit: 0 no alerts, 1 alerts, 2 invalid input.
"""
import argparse
from collections import Counter
import ipaddress
import json
import unittest


def summarize(lines, threshold):
    if threshold < 1:
        raise ValueError("threshold must be positive")
    counts = Counter()
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("event"), str):
                raise ValueError("event must be a string")
            if row["event"] == "login_failed":
                if not isinstance(row.get("source"), str):
                    raise ValueError("source must be an IP string")
                counts[str(ipaddress.ip_address(row["source"]))] += 1
        except ValueError as exc:
            raise ValueError("invalid event at line %d" % number) from exc
    return [{"source": source, "failures": count}
            for source, count in sorted(counts.items())
            if count >= threshold]


class Tests(unittest.TestCase):
    def test_threshold(self):
        line = '{"event":"login_failed","source":"192.0.2.1"}'
        self.assertEqual(summarize([line, line], 2),
                         [{"source": "192.0.2.1", "failures": 2}])
        self.assertEqual(summarize([line], 2), [])

    def test_ignore_success(self):
        self.assertEqual(summarize(['{"event":"login_ok"}'], 1), [])

    def test_invalid(self):
        for line in ['[]', 'not json', '{"event":"login_failed","source":"bad"}']:
            with self.assertRaises(ValueError):
                summarize([line], 1)

    def test_ipv6_normalization(self):
        rows = [json.dumps({"event": "login_failed", "source": ip})
                for ip in ("2001:db8::1", "2001:0db8:0:0:0:0:0:1")]
        self.assertEqual(summarize(rows, 2),
                         [{"source": "2001:db8::1", "failures": 2}])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner().run(
            unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        ).wasSuccessful() else 2
    if not args.file:
        parser.error("FILE required")
    try:
        with open(args.file, encoding="utf-8") as stream:
            alerts = summarize(stream, args.threshold)
    except (OSError, ValueError) as exc:
        parser.exit(2, str(exc) + "\n")
    print(json.dumps(alerts, indent=2))
    return int(bool(alerts))


if __name__ == "__main__":
    raise SystemExit(main())
