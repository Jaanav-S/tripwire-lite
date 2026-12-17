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
