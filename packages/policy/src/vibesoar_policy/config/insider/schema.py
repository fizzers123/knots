"""The schema of ``config/insider/guardrails.yaml`` (AN-021, ADR 0029 IR8), strict and
camelCase.

The pipeline's document model (``vibesoar_policy.config.schema.DocumentModel``): unknown keys
and snake_case spellings refused, values strict, every error with its schema path (G1).

The schema leaves to the guardrails what they own, so each refuses with its own code:

- a trigger kind is any slug here, so a kind such as ``ueba_score`` reaches IRG1
  (``trigger_ueba_not_allowed``) and a kind code does not know ``trigger_kind_unknown``;
- a legal entity's ``country`` may be missing here (IRG8, ``legal_entity_without_country``);
- the numbers have only the schema's sanity bounds; their ceilings in code are INS1, INS2
  and IRG6 (``above_ceiling``);
- ``dpiaReference`` and ``employeeNoticeReference`` may be missing here (INS3).

The document never names a person: who is in the owning team, in HR or Legal stays in the
identity provider, and who a case is about stays in the database (IR4).
"""

from typing import Annotated

from pydantic import Field, StringConstraints

from vibesoar_contracts.breaches import Jurisdiction
from vibesoar_contracts.ids import Slug
from vibesoar_policy.config.insider.vocabulary import (
    MAX_LEGAL_ENTITIES,
    MAX_SANE_DAYS,
    MAX_SANE_READERS,
    MAX_SANE_YEARS,
    MAX_TRIGGER_KINDS,
    InsiderRules,
)
from vibesoar_policy.config.schema import DocumentModel

_LINE = r"^[^\x00-\x1f\x7f]*$"
_TEXT = r"^[^\x00-\x09\x0b-\x1f\x7f]*$"
Label = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=_LINE)]
"""One line of plain text."""
Text = Annotated[str, StringConstraints(min_length=1, max_length=2000, pattern=_TEXT)]
"""Plain text over lines."""
Reference = Annotated[str, StringConstraints(max_length=120, pattern=_LINE)]
"""A reference of the bank's own records (a DPIA, an employee notice). May be empty here
so INS3 refuses it with its own code."""
Days = Annotated[int, Field(ge=1, le=MAX_SANE_DAYS)]
Years = Annotated[int, Field(ge=1, le=MAX_SANE_YEARS)]


class TriggerKindDocument(DocumentModel):
    """One trigger kind of IR2. ``enabled: false`` (or no entry) means a case never opens
    from it."""

    enabled: bool
    notes: Text | None = None


class LegalEntityDocument(DocumentModel):
    """A legal entity whose employees a case may be about (IRG8)."""

    name: Label
    country: Jurisdiction | None = None
    """ISO 3166-1 alpha-2 (``CH`` or an EU member state). Missing or ``other``: refused
    (IRG8, ``legal_entity_without_country``)."""
    rules: InsiderRules
    """The Swiss rules (ADR 0029 Q5). Outside Switzerland the entry carries the warning in
    ``notes`` (IRG8)."""
    notes: Text | None = None


class ReviewDocument(DocumentModel):
    """IR1 and IR6: the review date of a case and Legal's extensions."""

    period_days: Days
    """From the opening to the review date (ceiling 90)."""
    max_extension_days: Days
    """One extension by Legal at most (ceiling: the review period)."""
    max_case_days: Days
    """The total case duration, extensions included (ceiling 365)."""


class CollectionDocument(DocumentModel):
    """IRG6: how far back a collection request may reach."""

    max_window_days: Days
    """The window lies within the last ``maxWindowDays`` days (ceiling 365)."""


class RetentionDocument(DocumentModel):
    """IR6: when a closed case's subject link and evidence copies are deleted. A case
    referred to Legal is kept until Legal releases its hold (code, no value)."""

    no_finding_days: Days
    """After ``no_finding`` (ceiling 90)."""
    referred_hr_years: Years
    """After ``referred_hr`` (ceiling 10)."""


class RevealDocument(DocumentModel):
    """IR5: a reveal's duration and its named readers besides the requester."""

    default_days: Days
    max_days: Days
    """Ceiling 30; ``defaultDays`` at most this."""
    max_readers: Annotated[int, Field(ge=0, le=MAX_SANE_READERS)]
    """Ceiling 4."""


class GuardrailsDocument(DocumentModel):
    """``config/insider/guardrails.yaml``."""

    schema_version: int
    validated: bool
    """``true`` only once the bank's DPO and Legal checked the values; the shipped
    document is a demo example, ``false`` (ADR 0029: "Every shipped threshold is
    ``validated: false``")."""
    notes: Text | None = None
    dpia_reference: Reference | None = None
    """The DPIA of the programme (FADP Art. 22). Required (INS3)."""
    employee_notice_reference: Reference | None = None
    """The monitoring regulation and employee information (SECO; ArGV 3 Art. 5 and 6).
    Required (INS3)."""
    trigger_kinds: dict[Slug, TriggerKindDocument] = Field(max_length=MAX_TRIGGER_KINDS)
    legal_entities: dict[Slug, LegalEntityDocument] = Field(max_length=MAX_LEGAL_ENTITIES)
    review: ReviewDocument
    collection: CollectionDocument
    retention: RetentionDocument
    reveal: RevealDocument
