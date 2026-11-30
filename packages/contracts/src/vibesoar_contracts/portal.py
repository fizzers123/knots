"""Staff portal: security reports, access and firewall requests by any employee (KNOTS D4).

Every field is chosen from a catalog or a fixed list. ``justification`` and the security
report's ``description`` are the only free text, and they are bounded. Unknown fields
are rejected (``ContractModel`` forbids extras), so an employee can never set priority,
team, classification or assignee.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.approvals import ApprovalProgressStep, check_steps
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import EntityKind, RiskClass, TicketStatusFilter, TicketType
from vibesoar_contracts.ids import (
    EntityId,
    GroupId,
    ServiceId,
    Slug,
    TicketId,
    UserId,
    entity_kind_of,
    ticket_type_for_id,
)
from vibesoar_contracts.inventory import Environment
from vibesoar_contracts.masked import MASKED_FIELDS_DESCRIPTION, unique_masked
from vibesoar_contracts.workflows import workflow_for

MAX_FREE_TEXT = 2000
MAX_JUSTIFICATION = 2000


class SecurityReportCategory(StrEnum):
    PHISHING_MAIL = "phishing_mail"
    SUSPICIOUS_CALL = "suspicious_call"
    MALWARE = "malware"
    LOST_DEVICE = "lost_device"
    LOST_BADGE = "lost_badge"
    ACCOUNT_COMPROMISE = "account_compromise"
    DATA_LEAK = "data_leak"
    OTHER = "other"


class AffectedItem(StrEnum):
    """What was affected, as the employee can tell."""

    MY_MAIL = "my_mail"
    MY_LAPTOP = "my_laptop"
    MY_PHONE = "my_phone"
    MY_ACCOUNT = "my_account"
    CLIENT_DATA = "client_data"
    PAYMENTS = "payments"
    SHARED_DRIVE = "shared_drive"
    BUILDING_ACCESS = "building_access"
    NOTHING_KNOWN = "nothing_known"


class SecurityReportOutcome(StrEnum):
    """The triage result of a security report, shown to the requester in plain language."""

    CONVERTED_TO_CASE = "converted_to_case"
    NO_THREAT = "no_threat"
    DUPLICATE = "duplicate"
    ALREADY_HANDLED = "already_handled"
    MARKETING_OR_SPAM = "marketing_or_spam"
    OTHER = "other"


class EntitlementKind(StrEnum):
    DIRECTORY_GROUP = "directory_group"
    APPLICATION_ROLE = "application_role"


class PortService(StrEnum):
    """The fixed port and protocol list of firewall requests (``PORT_SERVICES``)."""

    HTTPS = "https"
    SSH = "ssh"
    SFTP = "sftp"
    SMB = "smb"
    RDP = "rdp"
    LDAPS = "ldaps"
    MSSQL = "mssql"
    POSTGRESQL = "postgresql"
    SYSLOG_TLS = "syslog_tls"
    SMTP_TLS = "smtp_tls"


PORT_SERVICES: dict[PortService, tuple[str, int]] = {
    PortService.HTTPS: ("tcp", 443),
    PortService.SSH: ("tcp", 22),
    PortService.SFTP: ("tcp", 22),
    PortService.SMB: ("tcp", 445),
    PortService.RDP: ("tcp", 3389),
    PortService.LDAPS: ("tcp", 636),
    PortService.MSSQL: ("tcp", 1433),
    PortService.POSTGRESQL: ("tcp", 5432),
    PortService.SYSLOG_TLS: ("tcp", 6514),
    PortService.SMTP_TLS: ("tcp", 587),
}
"""Protocol and port of each portal service."""

FIREWALL_OBJECT_KINDS = frozenset(
    {EntityKind.SERVICE_INSTANCE.value, EntityKind.ZONE.value, EntityKind.DEVICE.value}
)
"""A firewall request names service instances, zones or hosts from the inventory."""


class Entitlement(ContractModel):
    """One requestable entitlement: an inventory role or a directory group."""

    id: Slug
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=500)
    kind: EntitlementKind
    service_id: ServiceId | None = None
    group_id: GroupId | None = Field(default=None, description="For directory groups.")
    risk_class: RiskClass
    sod_conflicts_with: list[Slug] = Field(
        default_factory=list,
        max_length=50,
        description="Entitlements nobody may hold together with this one.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "Entitlement":
        if self.kind is EntitlementKind.DIRECTORY_GROUP and self.group_id is None:
            msg = "a directory group entitlement names its group"
            raise ValueError(msg)
        if self.kind is EntitlementKind.APPLICATION_ROLE and self.service_id is None:
            msg = "an application role names its service"
            raise ValueError(msg)
        if self.id in self.sod_conflicts_with:
            msg = "an entitlement cannot conflict with itself"
            raise ValueError(msg)
        return self


class FirewallObject(ContractModel):
    """A source or destination an employee may name in a firewall request: a zone or a
    service instance whose service holds internal data only."""

    id: EntityId
    kind: EntityKind
    name: str = Field(min_length=1, max_length=200)
    environment: Environment | None = Field(
        default=None, description="Of a service instance; zones span environments."
    )
    service_id: ServiceId | None = None

    @model_validator(mode="after")
    def _kind(self) -> "FirewallObject":
        if self.kind not in (EntityKind.ZONE, EntityKind.SERVICE_INSTANCE):
            msg = "a portal firewall object is a zone or a service instance"
            raise ValueError(msg)
        if (self.kind is EntityKind.SERVICE_INSTANCE) != (self.environment is not None):
            msg = "exactly a service instance names its environment"
            raise ValueError(msg)
        return self


class FirewallObjectQuery(ContractModel):
    environment: Environment = Field(description="Service instances of this environment.")
    q: str | None = Field(default=None, min_length=2, max_length=200)
    kind: EntityKind | None = None
    cursor: EntityId | None = None
    limit: int = Field(default=50, ge=1, le=200)


class EntitlementQuery(ContractModel):
    q: str | None = Field(default=None, min_length=2, max_length=200)
    service_id: ServiceId | None = None
    kind: EntitlementKind | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class SodConflict(ContractModel):
    """A segregation-of-duties conflict, shown to the requester and flagged to approvers."""

    entitlement_id: Slug
    conflicts_with: Slug | None = Field(
        default=None,
        description="The conflicting entitlement. Absent when a conflict exists but is not "
        "the caller's to know (a requester who asked for someone else).",
    )
    held_since: AwareDatetime | None = Field(
        default=None, description="Absent if the conflicting entitlement is also requested."
    )


class SecurityReportCreate(ContractModel):
    category: SecurityReportCategory
    occurred_at: AwareDatetime = Field(description="When it happened, as well as known.")
    affected: list[AffectedItem] = Field(min_length=1, max_length=len(AffectedItem))
    description: str = Field(min_length=1, max_length=MAX_FREE_TEXT)

    @model_validator(mode="after")
    def _unique(self) -> "SecurityReportCreate":
        if len(set(self.affected)) != len(self.affected):
            msg = "affected items must be unique"
            raise ValueError(msg)
        return self


class PortalAccessRequestCreate(ContractModel):
    for_user_id: UserId = Field(description="For whom; the caller or a person they manage.")
    entitlement_id: Slug
    starts_at: AwareDatetime
    ends_at: AwareDatetime | None = Field(default=None, description="Absent: until revoked.")
    justification: str = Field(min_length=1, max_length=MAX_JUSTIFICATION)

    @model_validator(mode="after")
    def _period(self) -> "PortalAccessRequestCreate":
        if self.ends_at is not None and self.ends_at <= self.starts_at:
            msg = "ends_at must be after starts_at"
            raise ValueError(msg)
        return self


class PortalFirewallRequestCreate(ContractModel):
    source_id: EntityId = Field(description="A service instance, zone or host.")
    destination_id: EntityId = Field(description="A service instance, zone or host.")
    service: PortService
    environment: Environment
    temporary_until: AwareDatetime | None = Field(
        default=None, description="Temporary rules expire then; absent for a permanent rule."
    )
    justification: str = Field(min_length=1, max_length=MAX_JUSTIFICATION)

    @model_validator(mode="after")
    def _objects(self) -> "PortalFirewallRequestCreate":
        for entity_id in (self.source_id, self.destination_id):
            if entity_kind_of(entity_id) not in FIREWALL_OBJECT_KINDS:
                msg = f"{entity_id} is not a service instance, zone or host"
                raise ValueError(msg)
        if self.source_id == self.destination_id:
            msg = "source and destination must differ"
            raise ValueError(msg)
        return self


class MyRequestQuery(ContractModel):
    status: TicketStatusFilter = TicketStatusFilter.OPEN
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class MyRequestMaskedField(StrEnum):
    """What a requester's item masks or withholds without need to know (NFR-07, AN-083,
    AN-093), as the ticket does: the ticket's own fields the item carries (``title``,
    ``updatedAt``, ``closedAt``), as the ticket's ``maskedFields`` names them, and what the
    item adds to a ticket whose text is masked: the outcome text and the segregation of
    duties conflicts, as the approvals inbox withholds them. The title and the outcome keep
    the marker; the dates are ``null`` and the conflicts ``[]``
    (:mod:`vibesoar_contracts.masked`). ``reportOutcome`` is a closed enum of the triage
    result, like ``state``, and is never masked.

    ``approvalSteps.decidedAt`` (AN-105): where the ticket's ``updatedAt`` or ``closedAt``
    is masked, when each step was decided is withheld (``null``) too, since a decision sets
    the ticket's ``updatedAt`` and a rejection its ``closedAt``."""

    TITLE = "title"
    OUTCOME = "outcome"
    UPDATED_AT = "updatedAt"
    CLOSED_AT = "closedAt"
    SOD_CONFLICTS = "sodConflicts"
    APPROVAL_STEPS_DECIDED_AT = "approvalSteps.decidedAt"


class MyRequest(ContractModel):
    """A work item as its requester sees it: no internal fields, notes or teams."""

    ticket_id: TicketId
    type: TicketType
    title: str = Field(min_length=1, max_length=300)
    state: Slug
    created_at: AwareDatetime
    updated_at: AwareDatetime | None = None
    closed_at: AwareDatetime | None = None
    outcome: str | None = Field(
        default=None,
        max_length=500,
        description="Plain-language result once closed, for example the triage outcome.",
    )
    report_outcome: SecurityReportOutcome | None = Field(
        default=None, description="Security reports only: the triage result, for i18n."
    )
    sod_conflicts: list[SodConflict] = Field(default_factory=list, max_length=50)
    approval_steps: list[ApprovalProgressStep] = Field(
        default_factory=list,
        max_length=10,
        description="Approval progress in role terms (line manager, service owner, ...): "
        "status and when decided, never who. Empty for items that need no approval.",
    )
    masked_fields: list[MyRequestMaskedField] = Field(
        default_factory=list,
        max_length=len(MyRequestMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _consistent(self) -> "MyRequest":
        check_steps(
            self.approval_steps,
            decided_at_withheld=MyRequestMaskedField.APPROVAL_STEPS_DECIDED_AT
            in self.masked_fields,
        )
        unique_masked(self.masked_fields)
        if MyRequestMaskedField.OUTCOME in self.masked_fields and self.outcome is None:
            msg = "a masked outcome is one the ticket has"
            raise ValueError(msg)
        _check_withheld(self)
        if ticket_type_for_id(self.ticket_id) is not self.type:
            msg = f"id {self.ticket_id} does not match type {self.type}"
            raise ValueError(msg)
        if self.report_outcome is not None and self.type is not TicketType.SECURITY_REPORT:
            msg = "only a security report has a report outcome"
            raise ValueError(msg)
        if self.state not in workflow_for(self.type).states:
            msg = f"state {self.state!r} is not valid for {self.type}"
            raise ValueError(msg)
        return self


def _check_withheld(item: MyRequest) -> None:
    """A withheld field carries no value: a masked date is ``null``, masked conflicts are
    ``[]`` (AN-085), so a masked value never reaches the reader."""
    withheld = {
        MyRequestMaskedField.UPDATED_AT: item.updated_at,
        MyRequestMaskedField.CLOSED_AT: item.closed_at,
        MyRequestMaskedField.SOD_CONFLICTS: item.sod_conflicts or None,
    }
    for name, value in withheld.items():
        if name in item.masked_fields and value is not None:
            msg = f"a masked {name} is withheld"
            raise ValueError(msg)
