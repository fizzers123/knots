"""The readiness warning of the suppressions kill switch (ADR 0025 S4).

``VIBESOAR_SUPPRESSIONS_ENABLED=false`` makes matching a no-op in this process (fail
visible: signals flow as if no suppression existed); ``/readyz`` then lists
``suppressions_disabled`` and ``knots_suppressions_enabled`` is 0. It never fails readiness.
"""

from typing import Final

from vibesoar_worker.detection.suppressions import SuppressionSettings

SUPPRESSIONS_DISABLED: Final = "suppressions_disabled"


def readiness_warnings() -> list[str]:
    return [] if SuppressionSettings().enabled else [SUPPRESSIONS_DISABLED]
