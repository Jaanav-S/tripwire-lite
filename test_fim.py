import hashlib
import json

import pytest

import fim

KEY = "test-key-that-is-long-enough"


def make_tree(root):
    (root / "conf").mkdir()
    (root / "conf" / "app.ini").write_text("debug = false\n")
    (root / "index.html").write_text("<h1>hi</h1>\n")
    (root / "app.log").write_text("noise\n")
    return root


def test_hash_file_matches_hashlib(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"x" * 200_000)
    assert fim.hash_file(path) == hashlib.sha256(b"x" * 200_000).hexdigest()


def test_snapshot_respects_ignore(tmp_path):
    files = fim.snapshot(make_tree(tmp_path), ignore=["*.log"])
    assert set(files) == {"conf/app.ini", "index.html"}


def test_no_changes(tmp_path):
    root = make_tree(tmp_path)
    assert not fim.compare(fim.snapshot(root), fim.snapshot(root)).any


def test_detects_added_removed_modified(tmp_path):
    root = make_tree(tmp_path)
    before = fim.snapshot(root)
    (root / "index.html").write_text("<h1>defaced</h1>\n")
    (root / "conf" / "app.ini").unlink()
    (root / "shell.php").write_text("<?php ?>\n")
    changes = fim.compare(before, fim.snapshot(root))
    assert changes.added == ["shell.php"]
    assert changes.removed == ["conf/app.ini"]
    assert changes.modified == ["index.html"]
