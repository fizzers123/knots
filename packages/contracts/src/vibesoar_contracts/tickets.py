"""Tickets, SLA and ticket mutations."""

from enum import StrEnum
from typing import Final

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import (
    ApprovalDecision,
    Classification,
    InvolvedFilter,
    Priority,
    SlaStatus,
    SortOrder,
    TicketSort,
    TicketStatusFilter,
    TicketType,
)
from vibesoar_contracts.ids import (
    ConnectorId,
    GroupId,
    ServiceId,
    Slug,
    TicketId,
    UserId,
    ticket_type_for_id,
)
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked
from vibesoar_contracts.tags import DEFAULT_EXCLUDED_TAGS, MAX_TAGS_PER_TICKET, TESTING_TAG
from vibesoar_contracts.workflows import is_closed_state, workflow_for

MAX_MARKDOWN = 20_000
MAX_SERVICES = 50
MAX_FILTER_VALUES = 20
MAX_DESCRIPTION_HTML = 200_000
INSIDER_CASE_TITLE = "Insider risk case"
"""The title of every ``insider_case`` (ADR 0029 IR3), for every reader: no list, search,
notification or reference names what or whom a case is about."""


class TicketMaskedField(StrEnum):
    """A ticket field that may hold client identifying data and is masked without need to
    know (NFR-07): what ``cidFields`` may name, and so what ``maskedFields`` names
    (:mod:`vibesoar_contracts.masked`). Every field of :class:`Ticket` except what makes a
    ticket a ticket for every reader (``id``, ``type``, ``state``, ``classification``,
    ``createdAt``), the masking itself (``cidFields``, ``maskedFields``), what is derived
    (``descriptionHtml``, rendered from ``descriptionMd`` as shown, so masked with it) and
    what belongs to the caller (``watching``, ``mayWatch``).

    Masked, ``title`` and ``descriptionMd`` hold the marker; every other field is withheld
    (AN-085): ``null``, or ``[]`` for a list. A masked ``tags`` keeps the system tags
    (``testing``), which every reader sees."""

    TITLE = "title"
    DESCRIPTION_MD = "descriptionMd"
    PRIORITY = "priority"
    ASSIGNMENT_GROUP_ID = "assignmentGroupId"
    ASSIGNEE_ID = "assigneeId"
    REQUESTER_ID = "requesterId"
    CREATED_BY = "createdBy"
    PARENT_ID = "parentId"
    UPDATED_AT = "updatedAt"
    CLOSED_AT = "closedAt"
    DUE_AT = "dueAt"
    SOURCE = "source"
    SERVICE_IDS = "serviceIds"
    SLA_POLICY_ID = "slaPolicyId"
    SLA = "sla"
    TAGS = "tags"
    LEGAL_HOLDS = "legalHolds"


NEVER_MASKED: Final = frozenset(
    {
        "id",
        "type",
        "state",
        "classification",
        "createdAt",
        "cidFields",
        "maskedFields",
        "descriptionHtml",
        "watching",
        "mayWatch",
    }
)
"""The ticket fields :class:`TicketMaskedField` leaves out, with its reasons."""


class SlaTarget(ContractModel):
    name: Slug
    minutes: int = Field(gt=0)
    business_hours: bool = False


class SlaPolicy(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    priority: Priority
    targets: list[SlaTarget] = Field(min_length=1)


MAX_TICKET_HOLDS = 20


class TicketLegalHold(ContractModel):
    """The hold banner (ADR 0029 IR7, AN-024): a legal hold holds this ticket's evidence.
    Its readers see the hold's id, since when and whether a release waits; never Legal's
    reference or reason (``LegalHold``, for ``legal_counsel`` and ``auditor``)."""

    id: str = Field(pattern=r"^LH-[1-9][0-9]{0,8}$")
    since: AwareDatetime
    release_requested: bool = False


class SlaClock(ContractModel):
    name: Slug
    due_at: AwareDatetime
    met_at: AwareDatetime | None = None
    breached: bool = False


class Ticket(ContractModel):
    id: TicketId
    type: TicketType
    title: str = Field(min_length=1, max_length=300)
    description_md: str = Field(default="", max_length=MAX_MARKDOWN)
    description_html: str | None = Field(
        default=None,
        max_length=MAX_DESCRIPTION_HTML,
        description="``descriptionMd`` rendered on the server (markdown-it, HTML disabled, "
        "sanitized with nh3) as the caller sees it: the CID mask when the description is "
        "masked, absent where the description is not shown. References are not linked. "
        "Sanitize again before inserting it (DOMPurify).",
    )
    state: Slug
    priority: Priority | None = Field(
        default=None,
        description="Always set, except in the requester view (ADR 0012), which hides it, "
        "and where it is masked (``maskedFields``, AN-085).",
    )
    classification: Classification
    cid_fields: list[TicketMaskedField] = Field(
        default_factory=list,
        max_length=len(TicketMaskedField),
        description="JSON names of fields that hold client identifying data (NFR-07).",
    )
    masked_fields: list[TicketMaskedField] = Field(
        default_factory=list,
        max_length=len(TicketMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )
    assignment_group_id: GroupId | None = Field(
        default=None,
        description="The team. Always set, except in the requester view (ADR 0012), which "
        "hides it, and where it is masked (``maskedFields``, AN-085).",
    )
    assignee_id: UserId | None = None
    requester_id: UserId | None = None
    created_by: UserId | None = Field(
        default=None, description="Who filed the ticket; never approves it (NFR-05)."
    )
    parent_id: TicketId | None = None
    created_at: AwareDatetime
    updated_at: AwareDatetime | None = None
    closed_at: AwareDatetime | None = Field(
        default=None,
        description="When the ticket entered a closed state of its workflow; cleared on reopen.",
    )
    due_at: AwareDatetime | None = Field(
        default=None,
        description="Remediation due date (findings, vulnerabilities) or expiry (exceptions).",
    )
    source: ConnectorId | None = Field(
        default=None,
        description="Connector that raised the ticket, or ``portal`` for the staff portal. "
        "Absent for tickets created by hand.",
    )
    service_ids: list[ServiceId] = Field(
        default_factory=list, max_length=MAX_SERVICES, description="Affected services."
    )
    watching: bool = Field(default=False, description="True if the caller watches the ticket.")
    may_watch: bool = Field(
        default=False,
        description="True if ``watchTicket`` lets the caller start watching (AN-063): "
        "``ticket.watch``, and a read that is not only a breach's parent incident (else 403 "
        "``breach_parent_read_only``). Unwatching needs no rule.",
    )
    sla_policy_id: Slug | None = None
    sla: list[SlaClock] = Field(default_factory=list)
    tags: list[Slug] = Field(
        default_factory=list,
        max_length=MAX_TAGS_PER_TICKET,
        description="Tag IDs from the catalog (``listTags``), sorted. ``testing`` marks a "
        "canary, scenario run or rehearsal: not a real incident (LIVE L9, L12). Where "
        "``tags`` is masked, only the system tags (AN-085).",
    )
    legal_holds: list[TicketLegalHold] = Field(
        default_factory=list,
        max_length=MAX_TICKET_HOLDS,
        description="The legal holds that hold this ticket and are not released, oldest "
        "first (the hold banner; ADR 0029 IR7). Never in the requester view.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "Ticket":
        if ticket_type_for_id(self.id) is not self.type:
            msg = f"id {self.id} does not match type {self.type}"
            raise ValueError(msg)
        if self.state not in workflow_for(self.type).states:
            msg = f"state {self.state!r} is not valid for {self.type}"
            raise ValueError(msg)
        if self.cid_fields and self.classification is not Classification.CID:
            msg = "cid_fields require classification 'cid'"
            raise ValueError(msg)
        unique_masked(self.masked_fields)
        if self.masked_fields and self.classification is not Classification.CID:
            msg = "only a 'cid' ticket has masked fields"
            raise ValueError(msg)
        if self.parent_id == self.id:
            msg = "a ticket cannot be its own parent"
            raise ValueError(msg)
        if self.type is TicketType.INSIDER_CASE:
            _insider_case_floors(self)
        if self.closed_at is not None:
            if not is_closed_state(self.type, self.state):
                msg = f"closed_at is set only in a closed state, not in {self.state!r}"
                raise ValueError(msg)
            if self.closed_at < self.created_at:
                msg = "closed_at is before created_at"
                raise ValueError(msg)
        if len(set(self.service_ids)) != len(self.service_ids):
            msg = "service_ids must be unique"
            raise ValueError(msg)
        if len(set(self.tags)) != len(self.tags):
            msg = "tags must be unique"
            raise ValueError(msg)
        return self


def _insider_case_floors(ticket: Ticket) -> None:
    """ADR 0029 IR1, IR3: an insider case is never the child of its trigger (only linked),
    is at least ``confidential``, and always carries the fixed title."""
    if ticket.parent_id is not None:
        msg = "an insider case is linked to its trigger, never its child"
        raise ValueError(msg)
    if ticket.classification is Classification.INTERNAL:
        msg = "an insider case is at least confidential"
        raise ValueError(msg)
    if ticket.title != INSIDER_CASE_TITLE:
        msg = f"an insider case's title is always {INSIDER_CASE_TITLE!r}"
        raise ValueError(msg)


class TicketCreate(ContractModel):
    type: TicketType
    title: str = Field(min_length=1, max_length=300)
    description_md: str = Field(default="", max_length=MAX_MARKDOWN)
    priority: Priority
    classification: Classification = Classification.INTERNAL
    assignment_group_id: GroupId
    assignee_id: UserId | None = None
    requester_id: UserId | None = None
    parent_id: TicketId | None = None
    sla_policy_id: Slug | None = None
    due_at: AwareDatetime | None = None
    service_ids: list[ServiceId] = Field(default_factory=list, max_length=MAX_SERVICES)


class TicketUpdate(ContractModel):
    """Partial update. Omitted fields stay unchanged. State changes use transitions."""

    title: str | None = Field(default=None, min_length=1, max_length=300)
    description_md: str | None = Field(default=None, max_length=MAX_MARKDOWN)
    priority: Priority | None = None
    classification: Classification | None = None


class TicketQuery(ContractModel):
    """Filters and sort of ``listTickets`` and ``listQueueTickets``.

    List filters match any of their values; different filters must all match. The cursor
    is a keyset on the sort key and the ID, so paging stays stable under a sort.
    """

    type: list[TicketType] = Field(default_factory=list, max_length=MAX_FILTER_VALUES)
    state: list[Slug] = Field(default_factory=list, max_length=MAX_FILTER_VALUES)
    priority: list[Priority] = Field(default_factory=list, max_length=MAX_FILTER_VALUES)
    classification: list[Classification] = Field(default_factory=list, max_length=MAX_FILTER_VALUES)
    assignment_group_id: list[GroupId] = Field(
        default_factory=list, max_length=MAX_FILTER_VALUES, description="Teams."
    )
    assignee_id: UserId | None = None
    requester_id: UserId | None = None
    parent_id: TicketId | None = None
    q: str | None = Field(
        default=None, min_length=2, max_length=200, description="Matches the ID and the title."
    )
    created_from: AwareDatetime | None = None
    created_to: AwareDatetime | None = None
    status: TicketStatusFilter = TicketStatusFilter.OPEN
    tag: list[Slug] = Field(
        default_factory=list,
        max_length=MAX_FILTER_VALUES,
        description="Tagged with any of these tags.",
    )
    exclude_tag: list[Slug] = Field(
        default_factory=list,
        max_length=MAX_FILTER_VALUES,
        description="Tagged with none of these tags. ``testing`` is always excluded unless "
        "``includeTesting`` is true.",
    )
    include_testing: bool = Field(
        default=False,
        description='Show work items tagged ``testing`` (the "Show test items" switch). '
        "Also needed to filter by ``tag=testing``.",
    )
    sla_status: list[SlaStatus] = Field(
        default_factory=list,
        max_length=len(SlaStatus),
        description="SLA at a glance (``SlaStatus``). Never matches a ticket whose SLA "
        "the caller does not see (requester view).",
    )
    involved: InvolvedFilter | None = Field(
        default=None,
        description="``me``: the caller is requester, assignee, creator, approver, watcher "
        "or mentioned. Never lifts the classification cap.",
    )
    sort: TicketSort = TicketSort.CREATED_AT
    order: SortOrder = SortOrder.DESC
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)

    @model_validator(mode="after")
    def _range(self) -> "TicketQuery":
        if (
            self.created_from is not None
            and self.created_to is not None
            and self.created_from > self.created_to
        ):
            msg = "created_from is after created_to"
            raise ValueError(msg)
        if set(self.tag) & set(self.exclude_tag):
            msg = "a tag cannot be both required and excluded"
            raise ValueError(msg)
        if TESTING_TAG in self.tag and not self.include_testing:
            msg = "tag=testing needs includeTesting=true"
            raise ValueError(msg)
        if TESTING_TAG in self.exclude_tag and self.include_testing:
            msg = "includeTesting=true contradicts excludeTag=testing"
            raise ValueError(msg)
        return self

    @property
    def excluded_tags(self) -> frozenset[str]:
        """The tags a matching work item must not carry: ``excludeTag`` plus ``testing``
        unless ``includeTesting``. Every list, queue, count and search applies this."""
        default = frozenset() if self.include_testing else DEFAULT_EXCLUDED_TAGS
        return frozenset(self.exclude_tag) | default


class TransitionRequest(ContractModel):
    to_state: Slug
    note_md: str = Field(default="", max_length=MAX_MARKDOWN)


class AssignRequest(ContractModel):
    assignment_group_id: GroupId | None = None
    assignee_id: UserId | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> "AssignRequest":
        if self.assignment_group_id is None and self.assignee_id is None:
            msg = "set assignment_group_id, assignee_id or both"
            raise ValueError(msg)
        return self


class TicketDecisionRequest(ContractModel):
    """Approve or reject a request ticket (four-eyes, NFR-05)."""

    decision: ApprovalDecision
    note_md: str = Field(default="", max_length=MAX_MARKDOWN)


class InvalidTransitionDetails(ContractModel):
    """``details`` of a 409 ``invalid_transition`` error."""

    from_state: Slug
    to_state: Slug
    allowed_next_states: list[Slug]
