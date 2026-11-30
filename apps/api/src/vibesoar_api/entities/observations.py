"""What a connector or the enrichment pipeline reports about one entity or edge.

These models validate connector input at the boundary (NFR-11) before anything reaches
the graph. They are a Python API for the worker, not part of the HTTP contract.
"""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind
from vibesoar_contracts.ids import ConnectorId, EntityId, entity_kind_of

AliasValue = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[^\s/]{1,240}$")]
"""Another name of the entity within its kind, for example ``jmeier@corp.example``."""


class Observation(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, str_strip_whitespace=True, populate_by_name=True
    )


class EntityObservation(Observation):
    """One source's view of an entity.

    ``aliases`` are the other identifiers the source knows for it: the sAMAccountName,
    the UPN, the Entra object id. Any alias that is already known resolves the
    observation to the existing node instead of creating a second one.
    """

    id: EntityId
    display_name: str = Field(min_length=1, max_length=300)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    aliases: list[AliasValue] = Field(default_factory=list, max_length=50)
    source: ConnectorId

    @property
    def kind(self) -> EntityKind:
        return EntityKind(entity_kind_of(self.id))

    @model_validator(mode="after")
    def _valid_kind_and_classification(self) -> "EntityObservation":
        kind = entity_kind_of(self.id)
        if kind not in {k.value for k in EntityKind}:
            msg = f"unknown entity kind {kind!r}"
            raise ValueError(msg)
        classification = self.attributes.get("classification")
        if classification is not None and classification not in {c.value for c in Classification}:
            msg = "attributes.classification must be internal, confidential or cid"
            raise ValueError(msg)
        return self


class EdgeObservation(Observation):
    """One source's view of an edge. ``from``/``to`` may be any alias of the entities."""

    from_: EntityId = Field(alias="from")
    to: EntityId
    kind: EdgeKind
    source: ConnectorId
