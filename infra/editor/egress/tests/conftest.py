"""``egress_proxy`` is a single file, not a package: put ``infra/editor/egress`` on the path
(mypy: ``MYPYPATH=infra/editor/egress``)."""

import sys
from pathlib import Path

EGRESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EGRESS))
