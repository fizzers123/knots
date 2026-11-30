"""What code fixes for the ``compliance`` domain: no document changes these.

- **Document names.** ``regime-<id>`` and ``framework-<id>``: the id inside a document must
  equal its name after the prefix (as the file name of today's data directory). Any other
  name is refused (``unknown_document``).
- **Bounds.** An offset is at most a year (CMP3): a typo such as ``amount: 7200`` hours
  must not make a legal deadline disappear behind the horizon.
- **The privacy family** (ADR 0028 PD5): the regimes for ``data_breach`` tickets. Each
  has a deadline from ``discovered`` (CMP6); each of their statutory rules states its
  legal ceiling and its source (CMP7); a submission to one of them needs an approved
  draft (``vibesoar_api.compliance.privacy``) and, when late, its reasons.
- **Legal ceilings in code** (CMP7): GDPR Art. 33(1)'s 72 hours from awareness for the
  notification of ``gdpr-art33``. The data states every ceiling; this one the data can
  never widen.
- **Targets** (CMP8): a bank target is at most 30 days from its anchor.
- **Notice rules** (CMP9, AN-051): a rule a breach notice meets (``satisfiedByNotice``,
  the data-subject clocks) is a ``target`` rule of a regime for ``data_breach`` only.
- **The guardrails** CMP1 to CMP9 (``guardrails``), named here once.
"""

from enum import StrEnum
from typing import Final

from vibesoar_contracts.compliance import DeadlineOffset
from vibesoar_contracts.enums import DeadlineAnchor, DurationUnit, TicketType

DOMAIN: Final = "compliance"
SCHEMA_VERSION: Final = 1

REGIME_PREFIX: Final = "regime-"
FRAMEWORK_PREFIX: Final = "framework-"
MAX_REGIMES: Final = 32
MAX_FRAMEWORKS: Final = 16

MAX_OFFSET: Final[dict[DurationUnit, int]] = {
    DurationUnit.HOURS: 366 * 24,
    DurationUnit.DAYS: 366,
    DurationUnit.MONTHS: 12,
}
"""CMP3: the longest offset of a deadline, per unit: one year."""

REPORTABLE_TYPE: Final = TicketType.INCIDENT
"""CMP4: at least one regime applies to incidents (FINMA reporting is mandatory)."""

PRIVACY_TYPE: Final = TicketType.DATA_BREACH
"""The privacy family: a regime whose ``ticketTypes`` include ``data_breach`` (CMP6, CMP7;
the submission checks of ``vibesoar_api.compliance``)."""

MAX_TARGET_HOURS: Final = 30 * 24
"""CMP8: a ``target`` offset is at most 30 days: 720 hours or 30 calendar days. A month
can have 31 days, so a target never counts in months."""

LEGAL_CEILINGS: Final[dict[tuple[str, str], DeadlineOffset]] = {
    ("gdpr-art33", "notification"): DeadlineOffset(
        anchor=DeadlineAnchor.DISCOVERED, amount=72, unit=DurationUnit.HOURS
    ),
}
"""CMP7: the ceilings code knows, per regime and rule. GDPR Art. 33(1): "not later than 72
hours after having become aware of it". A version that has the regime keeps the rule,
``statutory``, with a ceiling no longer than this one."""


class ComplianceGuardrail(StrEnum):
    """The guardrails of the domain (``DomainGuardrail`` of ``vibesoar_policy``)."""

    CMP1 = "CMP1"
    """Ids are unique (rules, criteria, controls, evidence queries); a document's id is
    its name."""
    CMP2 = "CMP2"
    """Every deadline runs from awareness: a ``discovered`` offset, or a submission of an
    earlier rule that has one. A clock never waits for a person's classification alone."""
    CMP3 = "CMP3"
    """An offset is at most a year."""
    CMP4 = "CMP4"
    """At least one regime applies to incidents."""
    CMP5 = "CMP5"
    """Every control in scope maps to a capability, and every evidence query it names is
    defined."""
    CMP6 = "CMP6"
    """A regime for ``data_breach`` tickets has a deadline from ``discovered``."""
    CMP7 = "CMP7"
    """A statutory rule stays within its legal ceiling."""
    CMP8 = "CMP8"
    """A target is at most 30 days."""
    CMP9 = "CMP9"
    """A rule met by a breach notice is a ``target`` of a ``data_breach`` regime only."""


def regime_document(regime_id: str) -> str:
    return f"{REGIME_PREFIX}{regime_id}"


def framework_document(framework_id: str) -> str:
    return f"{FRAMEWORK_PREFIX}{framework_id}"


def offset_hours(offset: DeadlineOffset) -> tuple[int, int]:
    """The shortest and longest wall-clock hours of an offset: a day may be 23 or 25 hours
    long (a clock change), a month 28 to 31 days."""
    if offset.unit is DurationUnit.HOURS:
        return offset.amount, offset.amount
    if offset.unit is DurationUnit.DAYS:
        return offset.amount * 24 - 1, offset.amount * 24 + 1
    return offset.amount * 28 * 24 - 1, offset.amount * 31 * 24 + 1


def within(offset: DeadlineOffset, ceiling: DeadlineOffset) -> bool:
    """``offset`` is never longer than ``ceiling``: the same anchor (and referenced rule),
    and no more of the same unit, or at most the ceiling's shortest length in hours."""
    if (offset.anchor, offset.submission_ref) != (ceiling.anchor, ceiling.submission_ref):
        return False
    if offset.unit is ceiling.unit:
        return offset.amount <= ceiling.amount
    return offset_hours(offset)[1] <= offset_hours(ceiling)[0]
