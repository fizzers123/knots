"""Details of the new work item types (KN-016): security report triage, findings,
security exceptions and threat advisory applicability."""

from datetime import datetime, timedelta
from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.compliance import EvidenceLink
from vibesoar_contracts.cti import AdvisorySource
from vibesoar_contracts.enums import Classification, EntityKind, Priority, TicketType
from vibesoar_contracts.ids import (
    EntityId,
    GroupId,
    ServiceId,
    Slug,
    TicketId,
    UserId,
    Uuid,
    entity_kind_of,
    ticket_type_for_id,
)
from vibesoar_contracts.portal import SecurityReportOutcome
from vibesoar_contracts.tickets import MAX_MARKDOWN, Ticket

MAX_EXCEPTION_MONTHS = 12
REMINDER_BEFORE = timedelta(days=30)
MAX_OUTCOME_TEXT = 500


def _check_type(ticket_id: str, ticket_type: TicketType) -> None:
    if ticket_type_for_id(ticket_id) is not ticket_type:
        msg = f"{ticket_id} is not a {ticket_type.value}"
        raise ValueError(msg)


def add_months(moment: datetime, months: int) -> datetime:
    """``moment`` plus whole calendar months; the day is clamped (31 Jan + 1 = 28/29 Feb)."""
    month_index = moment.month - 1 + months
    year, month = moment.year + month_index // 12, month_index % 12 + 1
    for day in (moment.day, 30, 29, 28):
        try:
            return moment.replace(year=year, month=month, day=day)
        except ValueError:
            continue
    msg = "unreachable"
    raise AssertionError(msg)


class SecurityReportConvert(ContractModel):
    """Convert a report into a case: a new incident, or an existing one with ``incidentId``.

    The report becomes a child of the incident, and its signals move to the incident.
    """

    incident_id: TicketId | None = Field(
        default=None, description="Join this open incident instead of creating one."
    )
    title: str | None = Field(default=None, min_length=1, max_length=300)
    priority: Priority = Priority.MEDIUM
    classification: Classification = Classification.INTERNAL
    assignment_group_id: GroupId | None = Field(
        default=None, description="Team of a new incident; absent: the report's team."
    )
    note_md: str = Field(default="", max_length=MAX_MARKDOWN, description="Internal note.")
    outcome: str = Field(
        min_length=1,
        max_length=MAX_OUTCOME_TEXT,
        description="Plain-language reply the requester reads.",
    )

    @model_validator(mode="after")
    def _target(self) -> "SecurityReportConvert":
        if self.incident_id is not None:
            _check_type(self.incident_id, TicketType.INCIDENT)
            if self.title is not None or self.assignment_group_id is not None:
                msg = "title and team are for a new incident, not when joining one"
                raise ValueError(msg)
        elif self.title is None:
            msg = "a new incident needs a title"
            raise ValueError(msg)
        return self


class SecurityReportConversion(ContractModel):
    report_id: TicketId
    incident: Ticket = Field(description="The new or joined incident, parent of the report.")
    created: bool = Field(description="False if the report joined an existing incident.")
    signal_ids: list[Uuid] = Field(
        default_factory=list, max_length=500, description="Signals carried over."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "SecurityReportConversion":
        _check_type(self.report_id, TicketType.SECURITY_REPORT)
        if self.incident.type is not TicketType.INCIDENT:
            msg = "a report converts into an incident"
            raise ValueError(msg)
        return self


class SecurityReportClose(ContractModel):
    reason: SecurityReportOutcome
    note_md: str = Field(default="", max_length=MAX_MARKDOWN, description="Internal note.")
    outcome: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_OUTCOME_TEXT,
        description="Plain-language reply; absent: the standard text for the reason.",
    )

    @model_validator(mode="after")
    def _reason(self) -> "SecurityReportClose":
        if self.reason is SecurityReportOutcome.CONVERTED_TO_CASE:
            msg = "use convertSecurityReport to convert a report"
            raise ValueError(msg)
        return self


class FindingSource(StrEnum):
    INTERNAL_AUDIT = "internal_audit"
    EXTERNAL_AUDIT = "external_audit"
    PENTEST = "pentest"
    REGULATOR = "regulator"


class FindingDetails(ContractModel):
    ticket_id: TicketId
    source: FindingSource
    authority: str | None = Field(
        default=None, min_length=1, max_length=50, description="Regulator only, e.g. FINMA."
    )
    reference: str = Field(
        min_length=1, max_length=100, description="The source's ID, e.g. IA-2026-14."
    )
    remediation_owner_id: UserId
    due_at: AwareDatetime = Field(description="Remediation due date; the ticket's dueAt.")
    evidence_refs: list[EvidenceLink] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _consistent(self) -> "FindingDetails":
        _check_type(self.ticket_id, TicketType.FINDING)
        if (self.source is FindingSource.REGULATOR) != (self.authority is not None):
            msg = "authority is named exactly for regulator findings"
            raise ValueError(msg)
        return self


class FindingDetailsCreate(ContractModel):
    """Records the details of a finding once. ``source`` and ``authority`` never change."""

    source: FindingSource
    authority: str | None = Field(
        default=None, min_length=1, max_length=50, description="Regulator only, e.g. FINMA."
    )
    reference: str = Field(
        min_length=1, max_length=100, description="The source's ID, e.g. IA-2026-14."
    )
    remediation_owner_id: UserId
    due_at: AwareDatetime = Field(description="Remediation due date; also the ticket's dueAt.")
    evidence_refs: list[EvidenceLink] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _authority(self) -> "FindingDetailsCreate":
        if (self.source is FindingSource.REGULATOR) != (self.authority is not None):
            msg = "authority is named exactly for regulator findings"
            raise ValueError(msg)
        return self


class FindingDetailsUpdate(ContractModel):
    """Partial update; omitted fields stay unchanged."""

    reference: str | None = Field(default=None, min_length=1, max_length=100)
    remediation_owner_id: UserId | None = None
    due_at: AwareDatetime | None = None
    evidence_refs: list[EvidenceLink] | None = Field(default=None, max_length=50)

    @model_validator(mode="after")
    def _not_empty(self) -> "FindingDetailsUpdate":
        if not self.model_fields_set:
            msg = "change at least one field"
            raise ValueError(msg)
        return self


class CompensatingControl(ContractModel):
    description: str = Field(min_length=1, max_length=500)
    control_id: Slug | None = Field(default=None, description="A control of a framework.")


class ExceptionDetails(ContractModel):
    """A time-limited risk acceptance: at most 12 months after approval (or the request
    while not approved), a reminder 30 days before expiry, and it expires by itself."""

    ticket_id: TicketId
    risk_owner_id: UserId
    risk_statement: str = Field(min_length=1, max_length=2000)
    compensating_controls: list[CompensatingControl] = Field(min_length=1, max_length=20)
    requested_at: AwareDatetime
    approved_at: AwareDatetime | None = None
    expires_at: AwareDatetime
    reminder_at: AwareDatetime = Field(description="Always 30 days before expires_at.")
    covered_ticket_ids: list[TicketId] = Field(
        default_factory=list,
        max_length=50,
        description="Work items it covers, e.g. the vulnerability that cannot be patched.",
    )

    @model_validator(mode="after")
    def _period(self) -> "ExceptionDetails":
        _check_type(self.ticket_id, TicketType.SECURITY_EXCEPTION)
        start = self.approved_at or self.requested_at
        if self.approved_at is not None and self.approved_at < self.requested_at:
            msg = "approved_at is before requested_at"
            raise ValueError(msg)
        if not start < self.expires_at <= add_months(start, MAX_EXCEPTION_MONTHS):
            msg = f"expires_at is after the start and at most {MAX_EXCEPTION_MONTHS} months later"
            raise ValueError(msg)
        if self.reminder_at != self.expires_at - REMINDER_BEFORE:
            msg = "reminder_at is 30 days before expires_at"
            raise ValueError(msg)
        if self.ticket_id in self.covered_ticket_ids:
            msg = "an exception cannot cover itself"
            raise ValueError(msg)
        if len(set(self.covered_ticket_ids)) != len(self.covered_ticket_ids):
            msg = "covered_ticket_ids must be unique"
            raise ValueError(msg)
        return self


class ExceptionDetailsUpdate(ContractModel):
    """Partial update; KNOTS recomputes ``reminderAt`` and checks the 12 month limit."""

    risk_owner_id: UserId | None = None
    risk_statement: str | None = Field(default=None, min_length=1, max_length=2000)
    compensating_controls: list[CompensatingControl] | None = Field(
        default=None, min_length=1, max_length=20
    )
    expires_at: AwareDatetime | None = None
    covered_ticket_ids: list[TicketId] | None = Field(default=None, max_length=50)

    @model_validator(mode="after")
    def _not_empty(self) -> "ExceptionDetailsUpdate":
        if not self.model_fields_set:
            msg = "change at least one field"
            raise ValueError(msg)
        return self


class ApplicabilityStatus(StrEnum):
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"
    """The inventory could not be read; nothing is concluded (NFR-12)."""


class AdvisoryApplicability(ContractModel):
    """The applicability check of an advisory against the inventory."""

    ticket_id: TicketId
    status: ApplicabilityStatus
    checked_at: AwareDatetime
    criteria: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="What was matched, e.g. ``CVE-2026-1234`` or ``vpn-appliance < 7.4.2``.",
    )
    matched_service_ids: list[ServiceId] = Field(default_factory=list, max_length=200)
    matched_host_ids: list[EntityId] = Field(default_factory=list, max_length=1000)
    message: str | None = Field(default=None, max_length=500)
    source: AdvisorySource | None = Field(
        default=None,
        description="Where the advisory came from: a CTI instance's collection and the "
        "report's producer (ADR 0030 CT5); absent for advisories raised otherwise.",
        exclude_if=lambda value: value is None,
    )

    @model_validator(mode="after")
    def _consistent(self) -> "AdvisoryApplicability":
        _check_type(self.ticket_id, TicketType.THREAT_ADVISORY)
        if any(entity_kind_of(h) != EntityKind.DEVICE.value for h in self.matched_host_ids):
            msg = "matched hosts are device entities"
            raise ValueError(msg)
        if any(not 1 <= len(c) <= 200 for c in self.criteria):
            msg = "criteria are 1 to 200 characters"
            raise ValueError(msg)
        matched = bool(self.matched_service_ids or self.matched_host_ids)
        if self.status is ApplicabilityStatus.APPLICABLE and not matched:
            msg = "an applicable advisory matched services or hosts"
            raise ValueError(msg)
        if self.status is not ApplicabilityStatus.APPLICABLE and matched:
            msg = "only an applicable advisory has matches"
            raise ValueError(msg)
        return self


ADVISORY_CHILD_TYPES = frozenset({TicketType.THREAT_HUNT, TicketType.VULNERABILITY})


class AdvisoryChild(ContractModel):
    type: TicketType = Field(description="``threat_hunt`` or ``vulnerability``.")
    title: str = Field(min_length=1, max_length=300)
    priority: Priority
    assignment_group_id: GroupId
    service_ids: list[ServiceId] = Field(default_factory=list, max_length=50)
    due_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _type(self) -> "AdvisoryChild":
        if self.type not in ADVISORY_CHILD_TYPES:
            msg = "an advisory creates threat hunts and vulnerabilities"
            raise ValueError(msg)
        return self


class AdvisoryChildrenCreate(ContractModel):
    """Create children of an applicable advisory, linked to it as their parent."""

    items: list[AdvisoryChild] = Field(min_length=1, max_length=50)
