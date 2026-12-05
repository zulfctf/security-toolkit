#!/usr/bin/env python3
"""Read-only directory integrity monitor. Python 3.9+, standard library only."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import stat

BLOCK_SIZE = 1024 * 1024
DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")


def file_hash(path):
    """Hash and measure the same open regular file; reject observable changes."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("not a regular file")
    h = hashlib.sha256()
    with os.fdopen(os.open(path, flags), "rb") as f:
        opened = os.fstat(f.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError("file replaced before hashing")
        for chunk in iter(lambda: f.read(BLOCK_SIZE), b""):
            h.update(chunk)
        after = os.fstat(f.fileno())
        current = path.lstat()
        def signature(s):
            return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if signature(opened) != signature(after) or signature(after) != signature(current):
            raise ValueError("file changed during hashing")
    return {"sha256": h.hexdigest(), "size": after.st_size}


def canonical_path(name):
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name:
        raise ValueError("invalid baseline path")
    p = PurePosixPath(name)
    if p.is_absolute() or any(part in ("", ".", "..") for part in name.split("/")) or str(p) != name:
        raise ValueError("invalid baseline path")
    return name


def raise_walk_error(error):
    raise error


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + repr(key))
        result[key] = value
    return result


def scan(root, excluded):
    entries = {}
    for directory, dirs, filenames in os.walk(root, followlinks=False, onerror=raise_walk_error):
        base = Path(directory)
        dirs[:] = sorted(d for d in dirs if not (base / d).is_symlink())
        for filename in sorted(filenames):
            path = base / filename
            if path.is_symlink() or not path.is_file() or path.resolve() == excluded:
                continue
            name = path.relative_to(root).as_posix()
            canonical_path(name)
            entries[name] = file_hash(path)
    return entries


def load_baseline(path):
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f, object_pairs_hook=reject_duplicate_keys)
    if not isinstance(data, dict) or type(data.get("version")) is not int or data.get("version") != 1 or data.get("algorithm") != "sha256":
        raise ValueError("unsupported baseline format")
    entries = data.get("files")
    if not isinstance(entries, dict):
        raise ValueError("baseline files must be an object")
    for name, entry in entries.items():
        canonical_path(name)
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "size"}
                or not isinstance(entry["sha256"], str)
                or not DIGEST_RE.fullmatch(entry["sha256"])
                or type(entry["size"]) is not int or entry["size"] < 0):
            raise ValueError("invalid baseline entry")
    return entries


def compare(before, after):
    results = []
    for name in sorted(before.keys() - after.keys()):
        results.append(("REMOVED", name))
    for name in sorted(after.keys() - before.keys()):
        results.append(("ADDED", name))
    for name in sorted(before.keys() & after.keys()):
        if before[name] != after[name]:
            results.append(("MODIFIED", name))
    return sorted(results, key=lambda result: (result[1], result[0]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("baseline", "check"))
    parser.add_argument("root", type=Path, help="directory to inspect")
    parser.add_argument("manifest", type=Path, help="baseline JSON path")
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("root must be a directory")
        manifest = args.manifest.resolve()
        if args.action == "check":
            before = load_baseline(manifest)
            after = scan(root, manifest)
            changes = compare(before, after)
            for status, name in changes:
                print(f"{status} {json.dumps(name, ensure_ascii=True)}")
            print(f"Compared {len(before)} baseline files against {len(after)} current files; {len(changes)} changes")
            return 1 if changes else 0
        current = scan(root, manifest)
        manifest.parent.mkdir(parents=True, exist_ok=True)
        import tempfile
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=manifest.parent,
                                             prefix=".security-baseline-", suffix=".tmp", delete=False) as out:
                temp_path = Path(out.name)
                json.dump({"version": 1, "algorithm": "sha256", "files": current}, out,
                          indent=2, sort_keys=True, ensure_ascii=True)
                out.write("\n")
            os.replace(temp_path, manifest)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
        print(f"Recorded {len(current)} files in {manifest}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
