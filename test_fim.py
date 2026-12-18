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
