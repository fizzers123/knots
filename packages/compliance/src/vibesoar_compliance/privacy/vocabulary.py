"""What code fixes for the ``privacy`` domain (AN-012, ADR 0028 PD6): no document changes
these.

- **One document,** ``breach`` (``config/privacy/breach.yaml``). Any other name is refused
  (``unknown_document``), and so is a version without it (``missing_document``).
- **The kept entries** of PRV6: the data categories every version keeps, and the marks
  they keep (ADR 0028 PD2: "``special_category``, ``criminal_proceedings`` or
  ``credentials`` in the categories: severity at least ``medium``"; "``client_identifying``
  (bank client confidentiality)").
- **The floor of PRV5:** two years, DSV Art. 15(4)'s minimum (ADR 0028 PD4: "default
  **10 years** (NFR-06's default; above DSV Art. 15(4)'s minimum of two years; the GDPR
  sets none). A guardrail refuses less than two years.").
- **The order** of likelihood, severity and rating, which the matrix and the floors read.
"""

from typing import Final

from vibesoar_contracts.breaches import BreachRiskRating, RiskLevel

DOMAIN: Final = "privacy"
DOCUMENT: Final = "breach"
DOCUMENTS: Final = (DOCUMENT,)
SCHEMA_VERSION: Final = 1

MAX_CONTROLLERS: Final = 16
MAX_ENTRIES: Final = 64
MAX_FLOORS: Final = 32
MAX_TEMPLATES: Final = 16
MAX_RETENTION_YEARS: Final = 100

MIN_RETENTION_YEARS: Final = 2
"""PRV5: DSV Art. 15(4) keeps the documentation at least two years."""

CLIENT_IDENTIFYING: Final = "client_identifying"
SPECIAL_CATEGORY: Final = "special_category"
CRIMINAL_PROCEEDINGS: Final = "criminal_proceedings"
CREDENTIALS: Final = "credentials"

KEPT_CATEGORIES: Final = (CLIENT_IDENTIFYING, SPECIAL_CATEGORY, CRIMINAL_PROCEEDINGS, CREDENTIALS)
"""PRV6: a version may add data categories, never remove these."""
KEPT_SENSITIVE: Final = frozenset({SPECIAL_CATEGORY, CRIMINAL_PROCEEDINGS})
"""PRV6: these stay ``sensitive`` (FADP Art. 5 let. c, GDPR Art. 9 and 10): they give the
signal ``sensitive_data_affected``."""
KEPT_CLIENT_IDENTIFYING: Final = frozenset({CLIENT_IDENTIFYING})
"""PRV6: this stays ``clientIdentifying``: a breach naming it is ``cid`` (ADR 0028 PD1,
NFR-07)."""

LEVELS: Final = (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH)
"""``likelihood`` and ``severity``, lowest first."""
RATINGS: Final = (BreachRiskRating.UNLIKELY, BreachRiskRating.RISK, BreachRiskRating.HIGH)
"""The rating, lowest first."""


def level_rank(level: RiskLevel) -> int:
    return LEVELS.index(level)


def rating_rank(rating: BreachRiskRating) -> int:
    return RATINGS.index(rating)
