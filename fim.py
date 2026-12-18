"""File integrity monitoring with HMAC-signed baselines."""

import argparse
import fnmatch
import hashlib
import hmac
import json
import os
import stat
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CHUNK = 1 << 16
FORMAT_VERSION = 1


class BaselineError(Exception):
    """The baseline is missing, malformed, or has been tampered with."""


def hash_file(path):
    """SHA-256 of a file, read in chunks so large files don't fill memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def ignored(rel, patterns):
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(Path(rel).name, p) for p in patterns)


def snapshot(root, ignore=()):
    """Record hash, size and permissions for every regular file under root."""
    root = Path(root)
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if ignored(rel, ignore):
                continue
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                files[rel] = {
                    "sha256": hash_file(path),
                    "size": info.st_size,
                    "mode": stat.filemode(info.st_mode),
                }
            except (PermissionError, FileNotFoundError) as err:
                files[rel] = {"error": type(err).__name__}
    return files


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def sign(body, key):
    return hmac.new(key.encode(), canonical(body), hashlib.sha256).hexdigest()


def save_baseline(path, root, files, key):
    body = {
        "version": FORMAT_VERSION,
        "root": str(Path(root).resolve()),
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": files,
    }
    Path(path).write_text(json.dumps({"body": body, "hmac": sign(body, key)}, indent=1), encoding="utf-8")


def load_baseline(path, key):
    """Load a baseline and verify its signature before trusting anything in it."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        body, signature = data["body"], data["hmac"]
    except (OSError, ValueError, KeyError, TypeError) as err:
        raise BaselineError(f"cannot read baseline: {err}") from err
    if not hmac.compare_digest(sign(body, key), signature):
        raise BaselineError("baseline signature does not match; it was modified or the key is wrong")
    if body.get("version") != FORMAT_VERSION:
        raise BaselineError(f"unsupported baseline version {body.get('version')}")
    return body


@dataclass
class Changes:
    added: list = field(default_factory=list)
    removed: list = field(default_factory=list)
    modified: list = field(default_factory=list)
    permissions: list = field(default_factory=list)

    @property
    def any(self):
        return bool(self.added or self.removed or self.modified or self.permissions)


def compare(old, new):
    changes = Changes()
    for rel in sorted(new.keys() - old.keys()):
        changes.added.append(rel)
    for rel in sorted(old.keys() - new.keys()):
        changes.removed.append(rel)
    for rel in sorted(old.keys() & new.keys()):
        before, after = old[rel], new[rel]
        if before.get("sha256") != after.get("sha256") or before.get("size") != after.get("size"):
            changes.modified.append(rel)
        elif before.get("mode") != after.get("mode"):
            changes.permissions.append(f"{rel} ({before.get('mode')} -> {after.get('mode')})")
    return changes


def format_report(changes):
    if not changes.any:
        return "No changes."
    lines = []
    for label, items in (("ADDED", changes.added), ("REMOVED", changes.removed),
                         ("MODIFIED", changes.modified), ("PERMISSIONS", changes.permissions)):
        lines += [f"{label:<12} {item}" for item in items]
    total = len(changes.added) + len(changes.removed) + len(changes.modified) + len(changes.permissions)
    lines.append(f"{total} change(s)")
    return "\n".join(lines)


def get_key():
    key = os.environ.get("FIM_KEY")
    if not key or len(key) < 16:
        sys.exit("Set FIM_KEY to a secret of at least 16 characters.")
    return key


def build_parser():
    parser = argparse.ArgumentParser(description="File integrity monitor")
    parser.add_argument("command", choices=["init", "check", "update"])
    parser.add_argument("root", help="directory to monitor")
    parser.add_argument("-b", "--baseline", required=True, help="baseline file")
    parser.add_argument("--ignore", action="append", default=[], help="shell pattern to skip (repeatable)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    key = get_key()
    current = snapshot(args.root, args.ignore)

    if args.command == "init":
        if Path(args.baseline).exists():
            sys.exit(f"{args.baseline} exists; use 'update' to replace it.")
        save_baseline(args.baseline, args.root, current, key)
        print(f"Baseline of {len(current)} files written to {args.baseline}")
        return 0

    try:
        baseline = load_baseline(args.baseline, key)
    except BaselineError as err:
        print(f"ALERT: {err}")
        return 2

    changes = compare(baseline["files"], current)
    print(format_report(changes))
    if args.command == "update":
        save_baseline(args.baseline, args.root, current, key)
        print("Baseline updated.")
        return 0
    return 1 if changes.any else 0


if __name__ == "__main__":
    sys.exit(main())
