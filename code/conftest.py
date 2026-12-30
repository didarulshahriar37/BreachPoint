"""Root conftest.py — adds code/ to sys.path so all packages
(scanner, agent, backend.app) are importable in tests without installation."""

import sys
from pathlib import Path

# Ensure the workspace root (code/) is on sys.path.
# This is already true when pytest is run from code/, but adding it
# explicitly makes the test suite runnable from any working directory.
ROOT = Path(__file__).parent.resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
