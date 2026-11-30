"""The source ceilings: the classification of every Bronze item of a source (LAYERS L6).

The classification of a raw item is not known until a flow has normalised it, so a Bronze
row carries the **ceiling** of its source: the highest classification that source can
deliver (ADR 0019 section 3.3). It is declared here, in code, next to the source's floor
(``min_classification`` of the source catalog); a source that is not declared counts as
``cid``. A flow's result never lowers it, and nothing at run time can.

``portal`` is excluded: it is KNOTS itself, and the report is already the work item
(LAYERS L4, L5).
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from vibesoar_contracts.enums import Classification

C = Classification

CEILINGS: Final[Mapping[str, Classification]] = MappingProxyType(
    {
        "dlp-gateway": C.CID,
        "report-phishing": C.CID,
        "sentinel": C.CONFIDENTIAL,
        "defender-xdr": C.CONFIDENTIAL,
        "defender-office": C.CONFIDENTIAL,
        "entra-id-protection": C.CONFIDENTIAL,
        "fortianalyzer": C.CONFIDENTIAL,
    }
)
"""The declared ceilings of the demo's sources (ADR 0019 section 3.3). ``dlp-gateway``
carries client data hits and ``report-phishing`` the mail content employees report: both
``cid``."""

UNDECLARED: Final = C.CID
"""The ceiling of a source that is not declared: the highest there is (deny by default)."""

EXCLUDED_SOURCES: Final = frozenset({"portal"})
"""Sources Bronze never records."""


def ceiling(source_id: str) -> Classification:
    """The classification of every Bronze item of ``source_id``."""
    return CEILINGS.get(source_id, UNDECLARED)


def recorded(source_id: str) -> bool:
    """Whether Bronze records the items of ``source_id`` at all."""
    return source_id not in EXCLUDED_SOURCES
