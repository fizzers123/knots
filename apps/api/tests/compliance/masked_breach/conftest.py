"""AN-110 test world: AN-013's breach world (``tests/breaches/conftest.py``: a throwaway
database, the demo's next ``rbac`` version, the ``privacy`` baseline, the compliance
catalog with the privacy regimes, frozen clocks), reused and never copied.

The breach test package ``breaches`` sits beside ``compliance`` under ``apps/api/tests``,
which pytest's importlib mode does not put on the path, so ``TESTS`` is added to it (the
pattern of ``tests/tickets/insider_paths``).
"""

import sys
from pathlib import Path

TESTS = str(Path(__file__).resolve().parents[2])
if TESTS not in sys.path:
    sys.path.append(TESTS)

from breaches import helpers  # noqa: E402 after the breaches package is on the path
from breaches.conftest import (  # noqa: E402, F401 fixtures of AN-013's world
    NOW,
    Caller,
    app,
    caller,
    client,
    compliance_v3,
    database_url,
    outbox_count,
    outbox_since,
    session,
    versions,
)
from breaches.test_masked_breach_times import _reclassify  # noqa: E402 after the path
from breaches.test_register import cid_dpo  # noqa: E402 after the path

__all__ = [
    "NOW",
    "Caller",
    "cid_dpo",
    "helpers",
    "outbox_count",
    "outbox_since",
    "reclassify",
]

reclassify = _reclassify
"""AN-107's reclassification: ``cid`` with the given ``cidFields``, ``updatedAt`` kept."""
