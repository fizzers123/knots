"""Lakehouse hunts: named, parameterised statements over the bank's lakehouse, run from a
work item (LY-032, ADR 0019 section 8, LAYERS L15).

- **Templates, never SQL.** A hunt names a template of a connector definition (ADR 0018
  content, four-eyes and owner approval for every change) and gives its typed parameters:
  one entity id and a window. No route takes a statement, a table or a column (L15).
- **Where.** Only on a case that hunts: an incident (``SEC-INC``) or a threat hunt
  (``SEC-HUN``), for ``incident_responder`` and ``analyst_l2`` who can read the work item.
- **What comes back.** Rows of entity ids, a time and a count, validated against the query
  kind's result model (ADR 0018 CG8, LY-T9); at most :data:`MAX_HUNT_ROWS`, more are cut
  and ``truncated`` is set.
- **Kept.** Each hunt is an append-only fact of its work item (``lakehouse_hunts``,
  migration 0023), listed newest first. One audit record and one system note per hunt,
  carrying ids, the template id, the row count and ``truncated``, never a row value.
"""

from datetime import timedelta
from enum import StrEnum
from typing import Final, Self

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.connector_content import RequestName
from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.ids import ConnectorId, EntityId, TicketId, UserId, Uuid

MAX_HUNT_ROWS: Final = 200
"""Rows one hunt keeps: the SDK's ``MAX_QUERY_ITEMS``; more are cut, ``truncated`` set."""
MAX_HUNT_WINDOW_DAYS: Final = 366
"""The longest window one hunt may cover (a year and a day)."""
MAX_ROW_ENTITIES: Final = 8
"""Entity ids one row carries (a user, an address, a device ...)."""
MAX_HUNTS_LISTED: Final = 50
"""``listLakehouseHunts`` answers the newest this many hunts of a work item."""
MAX_HUNT_TEMPLATES: Final = 100
HUNT_TICKET_PREFIXES: Final = ("SEC-INC-", "SEC-HUN-")
"""The work items a hunt may run on: incidents and threat hunts."""
HUNT_QUERY_KIND: Final = "lakehouse.hunt"
"""The query kind of ``vibesoar_connector_sdk.kinds.lakehouse`` every template implements."""
AUDIT_LAKEHOUSE_HUNT_RUN: Final = "lakehouse.hunt_run"
"""The audit event of one hunt: ids, the template id, the row count and ``truncated``."""


class LakehouseHuntRefusal(StrEnum):
    """Why a hunt was refused (the ``reason`` of a 409 or 503). Codes only, no values."""

    NOT_A_HUNT_WORK_ITEM = "not_a_hunt_work_item"
    """409: the work item is neither an incident nor a threat hunt."""
    TEMPLATE_NOT_OFFERED = "template_not_offered"
    """409: no lakehouse connector (or not the one named) offers this template."""
    CONNECTOR_AMBIGUOUS = "connector_ambiguous"
    """409: several lakehouse connectors offer ``lakehouse.hunt``; name one."""
    ENTITY_KIND_MISMATCH = "entity_kind_mismatch"
    """409: the template hunts another kind of entity than the one given."""
    CONNECTOR_UNAVAILABLE = "connector_unavailable"
    """503: the lakehouse did not answer (outage, timeout, stopped instance)."""
    RESULT_INVALID = "result_invalid"
    """503: the answer did not validate against the query kind's result model (CG8)."""


class LakehouseHuntParams(ContractModel):
    """The typed parameters of every hunt template: one entity and a window."""

    entity_id: EntityId
    since: AwareDatetime
    until: AwareDatetime

    @model_validator(mode="after")
    def _window(self) -> Self:
        if self.since >= self.until:
            msg = "since must be before until"
            raise ValueError(msg)
        if self.until - self.since > timedelta(days=MAX_HUNT_WINDOW_DAYS):
            msg = f"a hunt covers at most {MAX_HUNT_WINDOW_DAYS} days"
            raise ValueError(msg)
        return self


class LakehouseHuntRequest(ContractModel):
    """``runLakehouseHunt``: a template by name and its parameters, never SQL."""

    template_id: RequestName
    """The template's name in the connector definition (``sign_ins_of_user``)."""
    connector_id: ConnectorId | None = None
    """``None``: the one lakehouse connector that offers ``lakehouse.hunt``."""
    params: LakehouseHuntParams


class LakehouseHuntRow(ContractModel):
    """One row of a hunt: entity ids, a time and a count. Nothing else is kept."""

    entity_ids: list[EntityId] = Field(min_length=1, max_length=MAX_ROW_ENTITIES)
    at: AwareDatetime
    """When the row's activity was first seen in the window."""
    count: int = Field(ge=0)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        if len(set(self.entity_ids)) != len(self.entity_ids):
            msg = "entity ids are unique within a row"
            raise ValueError(msg)
        return self


class LakehouseHuntResult(ContractModel):
    """One hunt of a work item, as it was run and stored."""

    id: Uuid
    ticket_id: TicketId
    connector_id: ConnectorId
    connector_version: int | None = Field(default=None, ge=1)
    """The definition version that answered; ``None`` for a code connector."""
    template_id: RequestName
    params: LakehouseHuntParams
    rows: list[LakehouseHuntRow] = Field(max_length=MAX_HUNT_ROWS)
    truncated: bool
    """The lakehouse had more rows than :data:`MAX_HUNT_ROWS`; they were cut."""
    requested_by: UserId
    ran_at: AwareDatetime

    @model_validator(mode="after")
    def _hunt_item(self) -> Self:
        if not self.ticket_id.startswith(HUNT_TICKET_PREFIXES):
            msg = "a hunt belongs to an incident or a threat hunt"
            raise ValueError(msg)
        return self


class LakehouseHuntTemplate(ContractModel):
    """A template the work item's hunt section can offer: its name, its connector and the
    kind of entity it hunts. The statement itself is never shown here."""

    template_id: RequestName
    connector_id: ConnectorId
    connector_version: int | None = Field(default=None, ge=1)
    entity_kind: EntityKind


__all__ = [
    "AUDIT_LAKEHOUSE_HUNT_RUN",
    "HUNT_QUERY_KIND",
    "HUNT_TICKET_PREFIXES",
    "MAX_HUNTS_LISTED",
    "MAX_HUNT_ROWS",
    "MAX_HUNT_TEMPLATES",
    "MAX_HUNT_WINDOW_DAYS",
    "MAX_ROW_ENTITIES",
    "LakehouseHuntParams",
    "LakehouseHuntRefusal",
    "LakehouseHuntRequest",
    "LakehouseHuntResult",
    "LakehouseHuntRow",
    "LakehouseHuntTemplate",
]
