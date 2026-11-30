"""``knots_editor`` is not a workspace package: put ``infra/editor`` on the path (mypy:
``MYPYPATH=infra/editor``)."""

import sys
from pathlib import Path

EDITOR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EDITOR))
