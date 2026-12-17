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
