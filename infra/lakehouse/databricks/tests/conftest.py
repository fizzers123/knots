"""The reference job code is a single file run by Databricks, not a package: put its folder
on the path so the tests import it as ``knots_jobs`` (mypy: ``MYPYPATH`` in the Makefile)."""

import sys
from pathlib import Path

JOBS = Path(__file__).resolve().parents[1] / "jobs"
if str(JOBS) not in sys.path:
    sys.path.insert(0, str(JOBS))
