"""Entity graph and provenance."""

from enum import StrEnum
from typing import Final

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import EdgeKind, EntityKind
from vibesoar_contracts.ids import ConnectorId, EntityId, GroupId, TicketId, UserId, entity_kind_of
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked

ATTRIBUTES_PREFIX: Final = "attributes."


class EntityMaskedField(StrEnum):
    """What ``getEntity`` and ``getEntityNeighbourhood`` replace in a firewall record's
    attributes for a reader without need to know (NFR-07, :mod:`vibesoar_contracts.masked`,
    AN-109). A change record ``<rule>~<FW-CHG>`` stores its change's fields, so it masks
    exactly what ``getFirewallChange`` masks (``FirewallChangeMaskedField``, each name
    prefixed with ``attributes.``): the reason keeps the marker, the times of the push and
    the verification and the assessment are withheld (``null``). A recertification record
    ``<rule>~<FW-RCT>`` withholds ``appliedAt`` where its ticket's dates are masked: applying
    moves the ticket to ``implemented`` in the same instant.

    A membership ``group:<g>:member:<u>`` (AN-118) masks exactly what the identity answer
    masks (``MembershipMaskedField``, each name prefixed with ``attributes.``): ``updatedAt``
    and the removal's ``restoredAt`` are withheld, the removal's ``reason`` keeps the marker.
    The approvers it stores (``pending.approvedBy``, ``temporaryRemoval.approvedBy``) follow
    the rule of a provenance's approvals: withheld unless the reader reads the ticket they
    approved unmasked."""

    ATTRIBUTES_REASON_MD = "attributes.reasonMd"
    ATTRIBUTES_PUSH_PUSHED_AT = "attributes.push.pushedAt"
    ATTRIBUTES_VERIFICATION_VERIFIED_AT = "attributes.verification.verifiedAt"
    ATTRIBUTES_ASSESSMENT = "attributes.assessment"
    ATTRIBUTES_APPLIED_AT = "attributes.appliedAt"
    ATTRIBUTES_UPDATED_AT = "attributes.updatedAt"
    ATTRIBUTES_TEMPORARY_REMOVAL_REASON = "attributes.temporaryRemoval.reason"
    ATTRIBUTES_TEMPORARY_REMOVAL_RESTORED_AT = "attributes.temporaryRemoval.restoredAt"
    ATTRIBUTES_TEMPORARY_REMOVAL_APPROVED_BY = "attributes.temporaryRemoval.approvedBy"
    ATTRIBUTES_PENDING_APPROVED_BY = "attributes.pending.approvedBy"


MASKED_TEXT_ATTRIBUTES: Final = frozenset(
    {
        EntityMaskedField.ATTRIBUTES_REASON_MD,
        EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_REASON,
    }
)
"""The free texts among the masked attributes: they keep the marker, every other one is
``null``."""

FIREWALL_RECORD_ATTRIBUTES: Final = frozenset(
    {
        EntityMaskedField.ATTRIBUTES_REASON_MD,
        EntityMaskedField.ATTRIBUTES_PUSH_PUSHED_AT,
        EntityMaskedField.ATTRIBUTES_VERIFICATION_VERIFIED_AT,
        EntityMaskedField.ATTRIBUTES_ASSESSMENT,
        EntityMaskedField.ATTRIBUTES_APPLIED_AT,
    }
)
MEMBERSHIP_ATTRIBUTES: Final = frozenset(EntityMaskedField) - FIREWALL_RECORD_ATTRIBUTES
MASKED_ATTRIBUTES_BY_KIND: Final = {
    EntityKind.FIREWALL_RULE: FIREWALL_RECORD_ATTRIBUTES,
    EntityKind.GROUP: MEMBERSHIP_ATTRIBUTES,
}
"""The attributes an entity of a kind may name masked: a firewall record's (AN-109) on a
firewall rule, a membership's (AN-118) on a group; every other kind masks nothing."""


def attribute_at(attributes: dict[str, JsonValue], path: str) -> JsonValue:
    """The value at a dotted ``path`` of ``attributes`` (``push.pushedAt``), ``None`` where
    a step is missing or no object."""
    value: JsonValue = attributes
    for step in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(step)
    return value


class Entity(ContractModel):
    id: EntityId
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)
    sources: list[ConnectorId] = Field(default_factory=list)
    masked_fields: list[EntityMaskedField] = Field(
        default_factory=list,
        max_length=len(EntityMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _id_matches_kind(self) -> "Entity":
        if entity_kind_of(self.id) != self.kind.value:
            msg = f"id {self.id} does not match kind {self.kind}"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _masked(self) -> "Entity":
        """Only a firewall record (AN-109) and a membership (AN-118) mask attributes, each
        its own (:data:`MASKED_ATTRIBUTES_BY_KIND`): a masked free text is a non-empty text
        (the marker), every other masked attribute is ``null``."""
        unique_masked(self.masked_fields)
        allowed = MASKED_ATTRIBUTES_BY_KIND.get(self.kind, frozenset())
        foreign = [str(name) for name in self.masked_fields if name not in allowed]
        if foreign:
            msg = f"a {self.kind} entity names no masked attribute {', '.join(foreign)}"
            raise ValueError(msg)
        for name in self.masked_fields:
            value = attribute_at(self.attributes, name.removeprefix(ATTRIBUTES_PREFIX))
            if name in MASKED_TEXT_ATTRIBUTES:
                if not isinstance(value, str) or not value:
                    msg = f"{name} is named masked, so it holds the marker"
                    raise ValueError(msg)
            elif value is not None:
                msg = f"{name} is named masked, so it is null"
                raise ValueError(msg)
        return self


class Edge(ContractModel):
    from_: EntityId = Field(alias="from")
    to: EntityId
    kind: EdgeKind
    sources: list[ConnectorId] = Field(default_factory=list)


class Neighbourhood(ContractModel):
    root: EntityId
    depth: int = Field(ge=1, le=3)
    entities: list[Entity]
    edges: list[Edge]


class NeighbourhoodQuery(ContractModel):
    depth: int = Field(default=1, ge=1, le=3)
    kinds: list[EntityKind] = Field(default_factory=list)


class ProvenanceMaskedField(StrEnum):
    """What ``getEntityProvenance`` replaces for a reader without need to know (NFR-07,
    AN-109). The ``reason`` keeps the marker where the request ticket's ``descriptionMd`` is
    masked for the reader, or the request ticket does not load for them (fail closed): the
    reason is the request's own justification. ``nextReviewAt`` is withheld (``null``) where
    a recertification set it and that recertification's dates are masked for the reader:
    it is the moment of applying plus a fixed interval."""

    REASON = "reason"
    NEXT_REVIEW_AT = "nextReviewAt"


class Provenance(ContractModel):
    """Why a firewall rule or permission exists, and who answers for it."""

    object_id: EntityId
    request_ticket_id: TicketId | None = Field(
        description="Absent for orphaned objects, which need recertification."
    )
    business_owner_id: UserId | None
    technical_owner_group_id: GroupId | None
    reason: str = Field(max_length=2000)
    approvals: list[Approval] = Field(default_factory=list)
    next_review_at: AwareDatetime | None
    masked_fields: list[ProvenanceMaskedField] = Field(
        default_factory=list,
        max_length=len(ProvenanceMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "Provenance":
        """A masked reason is a non-empty text (the marker), a masked next review ``null``."""
        unique_masked(self.masked_fields)
        if ProvenanceMaskedField.REASON in self.masked_fields and not self.reason:
            msg = "reason is named masked, so it holds the marker"
            raise ValueError(msg)
        if (
            ProvenanceMaskedField.NEXT_REVIEW_AT in self.masked_fields
            and self.next_review_at is not None
        ):
            msg = "nextReviewAt is named masked, so it is null"
            raise ValueError(msg)
        return self
