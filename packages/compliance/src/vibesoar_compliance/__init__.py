"""Control frameworks and reporting regimes as data (NFR-13).

Decision support, not legal advice. The shipped data is a demo set; compliance must
validate it before production use (see ``README.md``).
"""

from vibesoar_compliance.assessment import DecisionError, decide, pending, suggest
from vibesoar_compliance.catalog import (
    DEFAULT_DATA_DIR,
    Catalog,
    CatalogCache,
    CatalogError,
    load_catalog,
)
from vibesoar_compliance.clock import Anchors, SubmissionTime, compute_deadlines
from vibesoar_compliance.documents import FrameworkDocument, RegimeDocument, Signal
from vibesoar_compliance.draft import DraftError, build_draft
from vibesoar_compliance.facts import BreachFacts, MeasureFact, TicketFacts
from vibesoar_compliance.signals import breach_signals, detect, present_signals

__all__ = [
    "DEFAULT_DATA_DIR",
    "Anchors",
    "BreachFacts",
    "Catalog",
    "CatalogCache",
    "CatalogError",
    "DecisionError",
    "DraftError",
    "FrameworkDocument",
    "MeasureFact",
    "RegimeDocument",
    "Signal",
    "SubmissionTime",
    "TicketFacts",
    "breach_signals",
    "build_draft",
    "compute_deadlines",
    "decide",
    "detect",
    "load_catalog",
    "pending",
    "present_signals",
    "suggest",
]
