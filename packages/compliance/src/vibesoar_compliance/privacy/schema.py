"""The schema of ``config/privacy/breach.yaml`` (AN-012, ADR 0028 PD6), strict and camelCase.

The pipeline's document model (``vibesoar_policy.config.schema.DocumentModel``): unknown keys
and snake_case spellings refused, values strict (``"2"`` is not a number), every error with
its schema path (G1). Enums wherever a value names something the code reads (jurisdictions,
levels, ratings, subject categories, notice sections), so a typo is an error.

The schema leaves to the guardrails what they own, so each refuses with its own code: a
controller without ``dpoTeam`` or ``jurisdiction`` (PRV1), a missing matrix cell (PRV2), a
template without one of its sections (PRV4), a retention of one year (PRV5).

The documents never name a person: who is in a DPO team stays in the identity provider.
"""

from typing import Annotated

from pydantic import Field, StringConstraints

from vibesoar_compliance.privacy.vocabulary import (
    MAX_CONTROLLERS,
    MAX_ENTRIES,
    MAX_FLOORS,
    MAX_RETENTION_YEARS,
    MAX_TEMPLATES,
)
from vibesoar_contracts.breaches import (
    BreachRiskRating,
    ControllerId,
    Jurisdiction,
    NoticeSection,
    RiskLevel,
    SubjectCategory,
    VocabularyId,
)
from vibesoar_contracts.ids import GroupId, Slug
from vibesoar_policy.config.schema import DocumentModel

_LINE = r"^[^\x00-\x1f\x7f]*$"
_TEXT = r"^[^\x00-\x09\x0b-\x1f\x7f]*$"
Label = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=_LINE)]
"""One line of plain text."""
Text = Annotated[str, StringConstraints(min_length=1, max_length=2000, pattern=_TEXT)]
"""Plain text over lines (Markdown in a template's guidance)."""
FloorId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,39}$")]
"""A floor of the risk method; ``floor_<id>`` is a suggestion input (``VocabularyId``)."""


class ControllerDocument(DocumentModel):
    """A controller (ADR 0028 PD1): it decides which regimes can apply and whose DPO team
    signs off. ``dpoTeam`` and ``jurisdiction`` are checked by PRV1."""

    name: Label
    jurisdiction: Jurisdiction | None = None
    dpo_team: GroupId | None = None
    notes: Text | None = None


class CategoryDocument(DocumentModel):
    """A data category of an assessment (DSV Art. 15(1)(c), GDPR Art. 33(3)(a))."""

    label: Label
    sensitive: bool = False
    """FADP Art. 5 let. c, GDPR Art. 9 and 10: gives ``sensitive_data_affected``."""
    client_identifying: bool = False
    """Bank client confidentiality (NFR-07): a breach naming it is ``cid`` (PD1)."""


class EntryDocument(DocumentModel):
    """An entry of a closed vocabulary (subject categories, likely harms)."""

    label: Label


class FloorDocument(DocumentModel):
    """A floor of the risk method: when the assessment names one of ``categories``, the
    severity is at least ``severity`` (ADR 0028 PD2). A floor only raises (PRV3)."""

    categories: list[VocabularyId] = Field(min_length=1, max_length=MAX_ENTRIES)
    severity: RiskLevel
    why: Label | None = None


class RiskMethodDocument(DocumentModel):
    """The bank's risk method (PD2): ``matrix`` maps ``likelihood`` to ``severity`` to the
    rating; the floors raise the severity first. Every pair is a cell (PRV2)."""

    matrix: dict[RiskLevel, dict[RiskLevel, BreachRiskRating]] = Field(max_length=3)
    floors: dict[FloorId, FloorDocument] = Field(default_factory=dict, max_length=MAX_FLOORS)


class TemplateSectionDocument(DocumentModel):
    heading: Label
    guidance: Text
    """What the author writes in this section, for the bank's client communication."""


class NoticeTemplateDocument(DocumentModel):
    """A data-subject notice template (PD3). Every section of ``NoticeSection`` (PRV4)."""

    name: Label
    sections: dict[NoticeSection, TemplateSectionDocument] = Field(max_length=len(NoticeSection))


class RetentionDocument(DocumentModel):
    """How long a breach ticket and its documentation are kept (PD4; PRV5: two years at
    least)."""

    years: int = Field(ge=1, le=MAX_RETENTION_YEARS)


class BreachDocument(DocumentModel):
    """``config/privacy/breach.yaml``."""

    schema_version: int
    validated: bool
    """``true`` only once the bank's DPO and Legal checked the method and the templates; the
    shipped document is a demo example, ``false`` (ADR 0028 PD2)."""
    notes: Text | None = None
    controllers: dict[ControllerId, ControllerDocument] = Field(
        min_length=1, max_length=MAX_CONTROLLERS
    )
    data_categories: dict[VocabularyId, CategoryDocument] = Field(
        min_length=1, max_length=MAX_ENTRIES
    )
    subject_categories: dict[SubjectCategory, EntryDocument] = Field(
        min_length=1, max_length=len(SubjectCategory)
    )
    likely_harms: dict[VocabularyId, EntryDocument] = Field(
        default_factory=dict, max_length=MAX_ENTRIES
    )
    risk_method: RiskMethodDocument
    notice_templates: dict[Slug, NoticeTemplateDocument] = Field(
        min_length=1, max_length=MAX_TEMPLATES
    )
    retention: RetentionDocument
