"""What code fixes for the ``insider`` domain (AN-021, ADR 0029 IR8): no document changes
these.

- **One document,** ``guardrails`` (``config/insider/guardrails.yaml``). Any other name is
  refused (``unknown_document``), and so is a version without it (``missing_document``).
- **The trigger kinds** are code (``vibesoar_contracts.insider.InsiderTriggerKind``, IR2's
  table). A version enables or disables them; it never adds one. A kind whose name says
  UEBA (:data:`UEBA_TERMS`) is refused by IRG1 whatever the schema accepts.
- **The ceilings** of IR6 and IR5 (ADR 0029: "All values come from the ``insider`` domain,
  with ceilings in code"). A version sets lower values, never higher ones.
- **The rules** a legal entity's cases follow: only the Swiss rules exist (ADR 0029 Q5,
  decided B: the EU subsidiary under the Swiss rules, its national rules not verified).
"""

import re
from enum import StrEnum
from typing import Final

from vibesoar_contracts.insider import (
    MAX_EXTENSION_DAYS,
    MAX_READERS,
    MAX_REVEAL_DAYS,
    TICKET_TRIGGERS,
    InsiderTriggerKind,
)

DOMAIN: Final = "insider"
DOCUMENT: Final = "guardrails"
DOCUMENTS: Final = (DOCUMENT,)
SCHEMA_VERSION: Final = 1

MAX_LEGAL_ENTITIES: Final = 32
MAX_TRIGGER_KINDS: Final = 32
"""Room for a refused name next to code's five kinds (the schema bound, not a ceiling)."""
MAX_SANE_DAYS: Final = 36_500
"""The schema's bound of any number of days (100 years): above it, a typo, not a value
the guardrails should weigh. The ceilings below are far lower."""
MAX_SANE_YEARS: Final = 100
MAX_SANE_READERS: Final = 100

REVIEW_PERIOD_CEILING_DAYS: Final = MAX_EXTENSION_DAYS
"""IR6: "review period | 30 days | 90 days" (the contract's ``MAX_EXTENSION_DAYS``)."""
CASE_DURATION_CEILING_DAYS: Final = 365
"""IR6: "the total case duration is at most 365 days"."""
COLLECTION_WINDOW_CEILING_DAYS: Final = 365
"""IR6 and IRG6: "collection window | 90 days back | 365 days"."""
NO_FINDING_RETENTION_CEILING_DAYS: Final = 90
"""IR6: "retention after ``no_finding`` | 30 days ... | 90 days"."""
REFERRED_HR_RETENTION_CEILING_YEARS: Final = 10
"""IR6: "retention after ``referred_hr`` | 2 years | 10 years"."""
REVEAL_CEILING_DAYS: Final = MAX_REVEAL_DAYS
"""IR5: "a duration (default 14 days, at most 30)"."""
READERS_CEILING: Final = MAX_READERS
"""IR5: "the requester plus at most 4 named persons"."""

KNOWN_TRIGGER_KINDS: Final = frozenset(k.value for k in InsiderTriggerKind)
TICKET_TRIGGER_KINDS: Final = frozenset(k.value for k in TICKET_TRIGGERS)

UEBA_TERMS: Final = frozenset(
    {"ueba", "uba", "score", "scoring", "band", "verdict", "factor", "anomaly", "baseline"}
)
"""IRG1: "A trigger is never a UEBA score, band, verdict or factor, of the built-in or an
external product". A trigger kind or reference with one of these words (split at
``_``, ``-``, ``.``, ``:``, ``/`` and spaces, any case) is refused, whether a schema
accepted it or not."""
_WORDS = re.compile(r"[^a-z0-9]+")


def words(text: str) -> frozenset[str]:
    """The lowercase words of ``text``, split at anything but a letter or a digit."""
    return frozenset(w for w in _WORDS.split(text.lower()) if w)


def names_ueba(text: str) -> bool:
    """Whether ``text`` names a UEBA score, band, verdict or factor (IRG1)."""
    return not words(text).isdisjoint(UEBA_TERMS)


class InsiderRules(StrEnum):
    """Which law's rules a legal entity's cases follow. Only the Swiss rules exist (ArGV 3
    Art. 26, OR Art. 328b, FADP; ADR 0029 Context). A country's own rules (GDPR Art. 88)
    are a later code change with its own legal check, never a content value."""

    CH = "CH"


SWISS: Final = "CH"
"""The country code of Switzerland: an entity elsewhere under the Swiss rules carries the
warning of ADR 0029 Q5 in its ``notes`` (IRG8)."""

__all__ = [
    "CASE_DURATION_CEILING_DAYS",
    "COLLECTION_WINDOW_CEILING_DAYS",
    "DOCUMENT",
    "DOCUMENTS",
    "DOMAIN",
    "KNOWN_TRIGGER_KINDS",
    "MAX_LEGAL_ENTITIES",
    "MAX_SANE_DAYS",
    "MAX_SANE_READERS",
    "MAX_SANE_YEARS",
    "MAX_TRIGGER_KINDS",
    "NO_FINDING_RETENTION_CEILING_DAYS",
    "READERS_CEILING",
    "REFERRED_HR_RETENTION_CEILING_YEARS",
    "REVEAL_CEILING_DAYS",
    "REVIEW_PERIOD_CEILING_DAYS",
    "SCHEMA_VERSION",
    "SWISS",
    "TICKET_TRIGGER_KINDS",
    "UEBA_TERMS",
    "InsiderRules",
    "names_ueba",
    "words",
]
