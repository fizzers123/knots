"""Per-source normalisers (KN-013) behind one interface, :class:`Normaliser`.

``normaliser_for(source_id)`` returns the registered normaliser; ``register`` replaces
one. KN-014 registers a ``vibesoar_worker.flows.FlowNormaliser`` for every source when
the worker imports ``vibesoar_worker.flows``: it runs the source's enabled and promoted
notebook flow (``flows/<source>/flow.ipynb``) and uses the Python normaliser below only
as the fallback when the source has no such flow. A source without a normaliser gets
every item rejected (``no_normaliser``), never stored unvalidated.
"""

from vibesoar_worker.detection.text import plain_text
from vibesoar_worker.signals.normalisers.base import (
    Normaliser,
    Outcome,
    RejectedError,
    SignalRecord,
    Status,
)
from vibesoar_worker.signals.normalisers.defender_office import DefenderOfficeNormaliser
from vibesoar_worker.signals.normalisers.defender_xdr import DefenderXdrNormaliser
from vibesoar_worker.signals.normalisers.dlp_gateway import DlpGatewayNormaliser
from vibesoar_worker.signals.normalisers.entra_protection import EntraProtectionNormaliser
from vibesoar_worker.signals.normalisers.fortianalyzer import FortiAnalyzerNormaliser
from vibesoar_worker.signals.normalisers.portal import PortalNormaliser
from vibesoar_worker.signals.normalisers.report_phishing import ReportPhishingNormaliser
from vibesoar_worker.signals.normalisers.sentinel import SentinelNormaliser

BUILTIN: tuple[Normaliser, ...] = (
    SentinelNormaliser(),
    DefenderXdrNormaliser(),
    DefenderOfficeNormaliser(),
    EntraProtectionNormaliser(),
    FortiAnalyzerNormaliser(),
    DlpGatewayNormaliser(),
    ReportPhishingNormaliser(),
    PortalNormaliser(),
)

_registry: dict[str, Normaliser] = {n.source_id: n for n in BUILTIN}


def register(normaliser: Normaliser) -> None:
    """Use ``normaliser`` for its source from now on (replaces the built-in one)."""
    _registry[normaliser.source_id] = normaliser


def reset() -> None:
    """Back to the built-in Python normalisers (tests)."""
    _registry.clear()
    _registry.update({n.source_id: n for n in BUILTIN})


def normaliser_for(source_id: str) -> Normaliser | None:
    return _registry.get(source_id)


def sources() -> list[str]:
    return sorted(_registry)


__all__ = [
    "BUILTIN",
    "Normaliser",
    "Outcome",
    "RejectedError",
    "SignalRecord",
    "Status",
    "normaliser_for",
    "plain_text",
    "register",
    "reset",
    "sources",
]
