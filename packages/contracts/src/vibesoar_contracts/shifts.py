"""Shift handover: the SOC's notes at the end of a shift (KNOTS).

The author writes it at the end of the shift; open cases are picked automatically and
added to ``openItems``. Someone of the next shift acknowledges it, which is audited.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import GroupId, TicketId, UserId, Uuid
from vibesoar_contracts.tickets import MAX_MARKDOWN

MAX_ITEMS = 200


class HandoverItemKind(StrEnum):
    OPEN_CASE = "open_case"
    WATCH_ITEM = "watch_item"
    DECISION = "decision"


class HandoverItem(ContractModel):
    ticket_id: TicketId
    kind: HandoverItemKind
    note: str = Field(default="", max_length=500)


def _check_items(items: list[HandoverItem]) -> None:
    keys = [(i.ticket_id, i.kind) for i in items]
    if len(set(keys)) != len(keys):
        msg = "each ticket appears once per item kind"
        raise ValueError(msg)


class ShiftHandover(ContractModel):
    id: Uuid
    team: GroupId
    shift_start: AwareDatetime
    shift_end: AwareDatetime
    author: UserId
    notes_md: str = Field(max_length=MAX_MARKDOWN)
    html: str = Field(default="", description="Server-rendered, sanitized notes (NFR-11).")
    open_items: list[HandoverItem] = Field(default_factory=list, max_length=MAX_ITEMS)
    acknowledged_by: UserId | None = None
    acknowledged_at: AwareDatetime | None = None
    created_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> "ShiftHandover":
        if self.shift_end <= self.shift_start:
            msg = "shift_end must be after shift_start"
            raise ValueError(msg)
        if (self.acknowledged_by is None) != (self.acknowledged_at is None):
            msg = "acknowledged_by and acknowledged_at are set together"
            raise ValueError(msg)
        if self.acknowledged_by is not None and self.acknowledged_by == self.author:
            msg = "the next shift acknowledges, not the author"
            raise ValueError(msg)
        _check_items(self.open_items)
        return self


class ShiftHandoverCreate(ContractModel):
    team: GroupId
    shift_start: AwareDatetime
    shift_end: AwareDatetime
    notes_md: str = Field(min_length=1, max_length=MAX_MARKDOWN)
    open_items: list[HandoverItem] = Field(
        default_factory=list,
        max_length=MAX_ITEMS,
        description="Watch items and decisions; the team's open cases are added by KNOTS.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "ShiftHandoverCreate":
        if self.shift_end <= self.shift_start:
            msg = "shift_end must be after shift_start"
            raise ValueError(msg)
        _check_items(self.open_items)
        return self


class ShiftHandoverQuery(ContractModel):
    team: GroupId | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=20, ge=1, le=100)
