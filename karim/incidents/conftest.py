"""Fixtures for this service's tests come from the shared karim/testkit.py.

:author: Karim Hajj Ali
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from testkit import *  # noqa: E402,F401,F403
