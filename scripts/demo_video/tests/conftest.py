"""``knots_video`` is not a workspace package: put ``scripts/demo_video`` on the path (mypy:
``MYPYPATH=scripts/demo_video``)."""

import sys
from pathlib import Path

DEMO_VIDEO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DEMO_VIDEO))
