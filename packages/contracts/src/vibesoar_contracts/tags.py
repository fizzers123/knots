"""Tags on work items (LIVE L12).

A tag is an ID from the tag catalog, never free text, so no client data ends up in a tag
(NFR-07). Two kinds:

- **System tags** are set and removed by KNOTS only, never by a person (not even
  ``platform_admin`` or ``soc_lead``): ``testing`` (canaries, scenario runs, operator
  rehearsals) and ``migrated-history`` (history imported from the previous ticket
  system). Nobody can hide a real incident by tagging it ``testing``.
- **Team tags** come from a catalog that SOC leads manage (``createTag``, ``updateTag``).
  Whoever may update a work item adds and removes them (``addTicketTag``,
  ``removeTicketTag``); each change is one activity entry and one audit record.

Lists, queues, queue counts and search leave out work items tagged ``testing`` unless the
caller asks for ``includeTesting=true`` (``TicketQuery.excluded_tags``).
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Slug, UserId

TESTING_TAG = "testing"
"""System tag of canary work items, scenario runs and operator rehearsals (L9, L12)."""
MIGRATED_HISTORY_TAG = "migrated-history"
"""System tag of the history imported from the previous ticket system (L4)."""
SYSTEM_TAGS = frozenset({TESTING_TAG, MIGRATED_HISTORY_TAG})
"""Every system tag. Migration 0014 creates exactly these; no route creates another."""
DEFAULT_EXCLUDED_TAGS = frozenset({TESTING_TAG})
"""Left out of every list, queue, count and search unless ``includeTesting=true``."""
MAX_TAGS_PER_TICKET = 20
MAX_LABEL = 60
MAX_TAG_DESCRIPTION = 300


class TagKind(StrEnum):
    SYSTEM = "system"
    """Set by KNOTS only."""
    TEAM = "team"
    """From the catalog the SOC leads manage; analysts add and remove them."""


class TagColor(StrEnum):
    """A design token name of the web app (``--color-<name>``), never a raw colour."""

    NEUTRAL = "neutral"
    ACCENT = "accent"
    SUCCESS = "success"
    WARNING = "warning"
    DANGER = "danger"


class Tag(ContractModel):
    id: Slug = Field(description="Catalog ID, for example ``third-party``.")
    label: str = Field(min_length=1, max_length=MAX_LABEL)
    description: str = Field(default="", max_length=MAX_TAG_DESCRIPTION)
    kind: TagKind
    color: TagColor = TagColor.NEUTRAL
    active: bool = Field(
        default=True, description="Inactive team tags stay on work items but cannot be added."
    )
    created_by: UserId | None = Field(default=None, description="Absent for system tags.")
    created_at: AwareDatetime | None = None
    updated_by: UserId | None = None
    updated_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _system(self) -> "Tag":
        if (self.id in SYSTEM_TAGS) != (self.kind is TagKind.SYSTEM):
            msg = "exactly the reserved system tag IDs are system tags"
            raise ValueError(msg)
        if self.kind is TagKind.SYSTEM and not self.active:
            msg = "a system tag is always active"
            raise ValueError(msg)
        if self.kind is TagKind.SYSTEM and (self.created_by or self.updated_by):
            msg = "system tags are created and changed by KNOTS, never by a person"
            raise ValueError(msg)
        return self


class TagQuery(ContractModel):
    kind: TagKind | None = None
    include_inactive: bool = False


class TagCreate(ContractModel):
    """A new team tag (``soc_lead``). System tag IDs are reserved."""

    id: Slug
    label: str = Field(min_length=1, max_length=MAX_LABEL)
    description: str = Field(default="", max_length=MAX_TAG_DESCRIPTION)
    color: TagColor = TagColor.NEUTRAL

    @model_validator(mode="after")
    def _not_reserved(self) -> "TagCreate":
        if self.id in SYSTEM_TAGS:
            msg = f"{self.id!r} is a reserved system tag"
            raise ValueError(msg)
        return self


class TagUpdate(ContractModel):
    """Partial update of a team tag; the ID and kind never change."""

    label: str | None = Field(default=None, min_length=1, max_length=MAX_LABEL)
    description: str | None = Field(default=None, max_length=MAX_TAG_DESCRIPTION)
    color: TagColor | None = None
    active: bool | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> "TagUpdate":
        if not self.model_fields_set:
            msg = "set at least one field"
            raise ValueError(msg)
        return self


class TicketTagAdd(ContractModel):
    """Body of ``addTicketTag``: a team tag from the catalog."""

    tag_id: Slug
