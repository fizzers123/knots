"""``knots_claude`` is not a workspace package: put ``infra/editor/claude`` on the path
(mypy: ``MYPYPATH=infra/editor/claude``)."""

import sys
from pathlib import Path

CLAUDE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CLAUDE))
