"""The impact report of a version: what changes for whom (ADR 0017 section 3).

The report is pure and lives in ``vibesoar_policy.config.impact`` (CF-022): the
structural diff, the gainers and losers, and the read count changes per ticket type and
classification. ``vibesoar_api.access_simulation.compute_impact`` feeds it with the
directory cache and the read counts under each version's ``reader_scope`` and the
person's row security. These names stay here for the life cycle's diff view and gate.
"""

from vibesoar_policy.config.impact import (
    ImpactTooLargeError,
    Person,
    compute,
    gainers,
    losers,
    permissions,
    person_changes,
    report_sha256,
    structural_diff,
)

__all__ = [
    "ImpactTooLargeError",
    "Person",
    "compute",
    "gainers",
    "losers",
    "permissions",
    "person_changes",
    "report_sha256",
    "structural_diff",
]
