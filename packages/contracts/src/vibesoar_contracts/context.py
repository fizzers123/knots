"""Ticket context sections, filled by enrichment (VS-021)."""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_contracts.ids import ConnectorId, Uuid
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked

MAX_BRONZE_REFS = 64
"""Sealed Bronze items one section cites at most (ND8)."""


class ContextSectionMaskedField(StrEnum):
    """What a section of a ``cid`` ticket withholds without need to know (NFR-07): the
    message reads the marker and the data is empty, both named whatever the section held, so
    a withheld section is told apart from an empty one (:mod:`vibesoar_contracts.masked`)."""

    MESSAGE = "message"
    DATA = "data"


class ContextSection(ContractModel):
    """A degraded section never fails the whole ticket (NFR-12)."""

    kind: ContextSectionKind
    status: ContextStatus
    source: ConnectorId | None = None
    fetched_at: AwareDatetime | None = None
    connector_version: int | None = Field(
        default=None,
        ge=1,
        description="The connector definition version asked (ADR 0018; lineage, ADR 0019 "
        "section 4); absent for a code connector and for sections from before.",
    )
    bronze_refs: list[Uuid] = Field(
        default_factory=list,
        max_length=MAX_BRONZE_REFS,
        description="Read only: the ids of the sealed Bronze items the answer was made from "
        "(ND8; lineage). Ids only, never content; absent before notebooks.",
        json_schema_extra={"readOnly": True},
    )
    message: str | None = Field(default=None, max_length=500)
    data: dict[str, JsonValue] = Field(default_factory=dict)
    masked_fields: list[ContextSectionMaskedField] = Field(
        default_factory=list,
        max_length=len(ContextSectionMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "ContextSection":
        unique_masked(self.masked_fields)
        if ContextSectionMaskedField.DATA in self.masked_fields and self.data:
            msg = "a masked section carries no data"
            raise ValueError(msg)
        return self
