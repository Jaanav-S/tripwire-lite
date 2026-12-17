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
