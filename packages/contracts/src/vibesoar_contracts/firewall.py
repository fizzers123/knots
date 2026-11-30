"""Firewall policy: imported rules with provenance, path analysis, changes with risk
check, push and verification, and rule recertification (VS-023). FT-010: the preview of a
proposed change and the ``modify`` kind."""

import ipaddress
from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, Field, StringConstraints, field_validator, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.decisions import Decision
from vibesoar_contracts.enums import Priority, RiskClass
from vibesoar_contracts.ids import GroupId, TicketId, UserId, Uuid
from vibesoar_contracts.masked import MASK_MARKER, MASKED_FIELDS_DESCRIPTION, unique_masked

RuleId = Annotated[str, StringConstraints(pattern=r"^firewall_rule:[a-z0-9][a-z0-9._-]{0,120}$")]
"""``firewall_rule:<firewall>-<policy id>``, for example ``firewall_rule:fw-zh-01-88``."""
ZoneId = Annotated[str, StringConstraints(pattern=r"^zone:[a-z0-9][a-z0-9._-]{0,120}$")]
"""``zone:<name>``, for example ``zone:office-clients``."""
AddressName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,78}$")]
"""A firewall address object name, for example ``Office-Clients-Net``."""
ServiceName = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_-]{0,31}$")]
"""A firewall service name, for example ``SMB``. ``ALL`` means every port."""
Port = Annotated[int, Field(ge=1, le=65535)]

MAX_REASON = 2000


class RuleAction(StrEnum):
    ACCEPT = "accept"
    DENY = "deny"


class FirewallChangeKind(StrEnum):
    NARROW = "narrow"
    """Replace sources, destinations or services by a subset of the current ones."""
    DISABLE = "disable"
    """Switch the rule off (the UI's "remove": reversible, deleted after recertification)."""
    MODIFY = "modify"
    """Replace sources, destinations or services by any other set: may widen the rule."""


class RiskFindingKind(StrEnum):
    OVERLAP = "overlap"
    """Another rule matches part of the same traffic."""
    CONFLICT = "conflict"
    """An overlapping rule decides the opposite (accept against deny)."""
    SHADOWED_BY = "shadowed_by"
    """An earlier rule matches all of this rule's traffic: the change has no effect."""
    SHADOWS = "shadows"
    """The changed rule matches all traffic of a later rule, which never matches again."""
    UNUSED = "unused"
    """No hits in the usage window."""
    BLOCKS_TRAFFIC = "blocks_traffic"
    """Flows seen in the usage window would no longer be allowed."""
    USAGE_UNKNOWN = "usage_unknown"
    """The traffic log could not be read, so the impact is unknown (fail closed)."""
    WIDENS = "widens"
    """The change allows traffic the rule does not allow today."""
    RULEBASE_UNKNOWN = "rulebase_unknown"
    """The rule base could not be read, so shadowing and conflicts are unknown."""
    INPUT_INCOMPLETE = "input_incomplete"
    """KNOTS could not describe the change completely, so it cannot be judged."""


class FindingSeverity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    HIGH = "high"


class PushStatus(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class VerificationStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"


class AddressObject(ContractModel):
    name: AddressName
    network: str = Field(
        min_length=3,
        max_length=43,
        description="IPv4 or IPv6 network in CIDR notation, host bits zero.",
    )

    @field_validator("network")
    @classmethod
    def _cidr(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_network(value, strict=True))
        except ValueError:
            msg = "network must be an IP network in CIDR notation with host bits zero"
            raise ValueError(msg) from None


class RuleSnapshot(ContractModel):
    """What a rule matches and decides, in policy order (first match wins)."""

    policy_id: int = Field(ge=0, le=999_999)
    name: str = Field(min_length=1, max_length=200)
    source_zone_id: ZoneId | None = Field(description="``null`` matches any zone.")
    destination_zone_id: ZoneId | None
    source_addresses: list[AddressObject]
    destination_addresses: list[AddressObject]
    services: list[ServiceName]
    ports: list[Port] | None = Field(description="``null`` matches every port.")
    action: RuleAction
    enabled: bool


class RuleProvenanceMaskedField(StrEnum):
    """What the firewall's rule answers (``listFirewallRules``, ``getFirewallRule``, the
    preview's touched rules) replace for a reader without need to know (NFR-07, AN-113),
    exactly as ``getEntityProvenance`` does (``ProvenanceMaskedField``, AN-109): the
    ``reason`` keeps the marker where the request ticket masks its ``descriptionMd`` for
    the reader, or does not load for them (fail closed); ``nextReviewAt`` is withheld
    (``null``) where an applied recertification whose dates are masked for the reader set
    it."""

    REASON = "reason"
    NEXT_REVIEW_AT = "nextReviewAt"


class RuleProvenance(ContractModel):
    request_ticket_id: TicketId | None
    business_owner_id: UserId | None
    technical_owner_group_id: GroupId | None
    reason: str = Field(max_length=MAX_REASON)
    next_review_at: AwareDatetime | None
    masked_fields: list[RuleProvenanceMaskedField] = Field(
        default_factory=list,
        max_length=len(RuleProvenanceMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "RuleProvenance":
        """A named reason holds the marker, a named next review is ``null``. An unnamed
        reason may equal the marker (a real text that equals it is not masked,
        :mod:`vibesoar_contracts.masked`), and an unnamed next review may be ``null`` (a
        rule with no review scheduled)."""
        unique_masked(self.masked_fields)
        named = set(self.masked_fields)
        if RuleProvenanceMaskedField.REASON in named and self.reason != MASK_MARKER:
            msg = "reason is named masked, so it holds the marker"
            raise ValueError(msg)
        if RuleProvenanceMaskedField.NEXT_REVIEW_AT in named and self.next_review_at is not None:
            msg = "nextReviewAt is named masked, so it is null"
            raise ValueError(msg)
        return self


class FirewallRule(ContractModel):
    id: RuleId
    firewall: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=300)
    rule: RuleSnapshot
    hit_count: int = Field(ge=0)
    hits_90d: int | None = Field(default=None, ge=0, alias="hits90d")
    last_hit_at: AwareDatetime | None = None
    orphaned: bool = Field(description="True when no request ticket is recorded.")
    provenance: RuleProvenance | None
    open_ticket_ids: list[TicketId] = Field(
        default_factory=list, description="Open changes and recertifications of this rule."
    )
    recertification: Decision | None = Field(
        default=None,
        description="The newest recertification selection of KNOTS Simple Firewall Rule "
        "Management (``firewall_recertification``), if any.",
    )


class RulebaseImport(ContractModel):
    firewall: str = Field(min_length=1, max_length=64)
    imported_at: AwareDatetime
    rules: list[RuleId]
    zones: list[ZoneId]
    orphaned: list[RuleId]
    recertification_ticket_ids: list[TicketId] = Field(
        description="Recertification tickets opened for orphaned rules by this import."
    )


class PathQuery(ContractModel):
    source_zone_id: ZoneId
    destination_zone_id: ZoneId
    port: Port
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            msg = "must be an IP address"
            raise ValueError(msg) from None


class PathResult(ContractModel):
    reachable: bool
    rule_id: RuleId | None = Field(
        description="The first matching rule; ``null`` is implicit deny."
    )
    action: RuleAction | None
    matching_rule_ids: list[RuleId] = Field(
        description="Every enabled rule that matches, in policy order."
    )


class FirewallChangeCreate(ContractModel):
    """Propose a change to one rule from a ticket, usually an incident."""

    source_ticket_id: TicketId
    rule_id: RuleId
    kind: FirewallChangeKind
    title: str | None = Field(default=None, min_length=1, max_length=300)
    reason_md: str = Field(min_length=1, max_length=MAX_REASON)
    priority: Priority | None = Field(default=None, description="Default: the source ticket's.")
    source_addresses: list[AddressObject] = Field(default_factory=list, max_length=50)
    destination_addresses: list[AddressObject] = Field(default_factory=list, max_length=50)
    services: list[ServiceName] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _fits_kind(self) -> "FirewallChangeCreate":
        lists = (self.source_addresses, self.destination_addresses, self.services)
        if self.kind is not FirewallChangeKind.DISABLE and not any(lists):
            msg = "a change names new sourceAddresses, destinationAddresses or services"
            raise ValueError(msg)
        if self.kind is FirewallChangeKind.DISABLE and any(lists):
            msg = "disabling a rule takes no addresses or services"
            raise ValueError(msg)
        for addresses in (self.source_addresses, self.destination_addresses):
            names = [a.name for a in addresses]
            if len(set(names)) != len(names):
                msg = "address object names must be unique"
                raise ValueError(msg)
        return self


class UsageSummary(ContractModel):
    window_days: int = Field(ge=1)
    complete: bool = Field(description="False when the traffic log was unavailable.")
    hits: int | None = Field(ge=0)
    last_hit_at: AwareDatetime | None
    affected_flows: int | None = Field(
        ge=0, description="Flows in the window the proposed rule would no longer allow."
    )
    affected_sources: list[str] = Field(default_factory=list, max_length=100)


class RiskFinding(ContractModel):
    kind: RiskFindingKind
    severity: FindingSeverity
    rule_id: RuleId | None = None
    message: str = Field(min_length=1, max_length=500)


class RiskAssessment(ContractModel):
    risk_class: RiskClass
    checked_at: AwareDatetime
    findings: list[RiskFinding]
    usage: UsageSummary


class PushStep(ContractModel):
    action_id: str = Field(pattern=r"^[a-z_]+\.[a-z_]+$")
    message: str = Field(max_length=1000)


class PushRecord(ContractModel):
    action_run_id: Uuid
    status: PushStatus
    pushed_by: UserId
    pushed_at: AwareDatetime | None = Field(
        description="When it was pushed. ``null`` exactly where the change's ``maskedFields`` "
        "names ``push.pushedAt`` (AN-107)."
    )
    steps: list[PushStep]
    error: str | None = Field(default=None, max_length=500)


class VerificationCheck(ContractModel):
    name: str = Field(min_length=1, max_length=100)
    passed: bool
    message: str = Field(max_length=500)


class Verification(ContractModel):
    status: VerificationStatus
    verified_by: UserId
    verified_at: AwareDatetime | None = Field(
        description="When it was verified. ``null`` exactly where the change's "
        "``maskedFields`` names ``verification.verifiedAt`` (AN-107)."
    )
    checks: list[VerificationCheck]


class FirewallChangeMaskedField(StrEnum):
    """What ``getFirewallChange`` replaces for a reader without need to know (NFR-07,
    :mod:`vibesoar_contracts.masked`): on a ``cid`` change the reason (the marker), and
    where the ticket's ``updatedAt`` or ``closedAt`` is masked for the reader the times of
    the push and the verification (``null``, AN-107): a push moves the ticket to
    ``implemented`` and a passed verification closes it in the same instant. The reader's
    own push or verification keeps its time: their own act. There the assessment is
    withheld as a whole (``null``): its decision time is a system note's, and a decided
    :class:`Decision` always carries it, so the time cannot be withheld on its own. The
    risk class and findings of ``risk`` stay."""

    REASON_MD = "reasonMd"
    PUSH_PUSHED_AT = "push.pushedAt"
    VERIFICATION_VERIFIED_AT = "verification.verifiedAt"
    ASSESSMENT = "assessment"


class FirewallChange(ContractModel):
    ticket_id: TicketId
    state: str = Field(min_length=1, max_length=64)
    rule_id: RuleId
    kind: FirewallChangeKind
    reason_md: str = Field(max_length=MAX_REASON)
    source_ticket_id: TicketId
    request_ticket_id: TicketId | None = Field(description="The request that created the rule.")
    linked_ticket_ids: list[TicketId]
    requested_by: UserId
    business_owner_id: UserId | None
    current: RuleSnapshot
    proposed: RuleSnapshot
    risk: RiskAssessment
    push: PushRecord | None = None
    verification: Verification | None = None
    created_at: AwareDatetime
    assessment: Decision | None = Field(
        default=None,
        description="The change risk assessment of KNOTS Simple Firewall Rule Management "
        "(``firewall_change_risk``): ``pending`` until the decision flow has decided it.",
    )
    masked_fields: list[FirewallChangeMaskedField] = Field(
        default_factory=list,
        max_length=len(FirewallChangeMaskedField),
        description=MASKED_FIELDS_DESCRIPTION,
    )

    @model_validator(mode="after")
    def _masked(self) -> "FirewallChange":
        """A time is ``null`` exactly where ``maskedFields`` names it (AN-107)."""
        unique_masked(self.masked_fields)
        named = set(self.masked_fields)
        if self.push is not None and (self.push.pushed_at is None) != (
            FirewallChangeMaskedField.PUSH_PUSHED_AT in named
        ):
            msg = "push.pushedAt is null exactly where maskedFields names it"
            raise ValueError(msg)
        if self.verification is not None and (self.verification.verified_at is None) != (
            FirewallChangeMaskedField.VERIFICATION_VERIFIED_AT in named
        ):
            msg = "verification.verifiedAt is null exactly where maskedFields names it"
            raise ValueError(msg)
        if FirewallChangeMaskedField.PUSH_PUSHED_AT in named and self.push is None:
            msg = "push.pushedAt is withheld only on a push"
            raise ValueError(msg)
        if FirewallChangeMaskedField.VERIFICATION_VERIFIED_AT in named and (
            self.verification is None
        ):
            msg = "verification.verifiedAt is withheld only on a verification"
            raise ValueError(msg)
        if FirewallChangeMaskedField.ASSESSMENT in named and self.assessment is not None:
            msg = "a withheld assessment is null"
            raise ValueError(msg)
        return self


class PreviewPath(ContractModel):
    """One probe of the preview: a source the rule allows today or would allow after the
    change, to the rule's first destination, on its first port."""

    source_ip: str = Field(min_length=2, max_length=45)
    destination_ip: str = Field(min_length=2, max_length=45)
    port: Port
    kept: bool = Field(description="True when the proposed rule still names this source.")
    before: PathResult
    after: PathResult


class TouchedRule(ContractModel):
    """A rule the change touches: the changed rule, or one a finding names."""

    rule_id: RuleId
    display_name: str = Field(min_length=1, max_length=300)
    policy_id: int = Field(ge=0, le=999_999)
    action: RuleAction
    enabled: bool
    orphaned: bool
    provenance: RuleProvenance | None


class FirewallChangePreview(ContractModel):
    """What a proposal would do, before it is submitted: nothing is created or queued.

    ``risk`` is KNOTS' reference check (``risk.py``) on the rule base and the traffic log
    of now; the binding assessment is the decision flow's, after the proposal."""

    rule_id: RuleId
    kind: FirewallChangeKind
    current: RuleSnapshot
    proposed: RuleSnapshot
    risk: RiskAssessment
    paths: list[PreviewPath] = Field(max_length=10)
    touched_rules: list[TouchedRule] = Field(
        max_length=21, description="The changed rule first, then every rule a finding names."
    )


class PushRequest(ContractModel):
    dry_run: bool = False
    confirm: bool = Field(
        default=False, description="Must be true for a real push (NFR-16 confirmation)."
    )


class PushResult(ContractModel):
    dry_run: bool
    steps: list[PushStep]
    change: FirewallChange


class RecertificationCampaignCreate(ContractModel):
    due_before: AwareDatetime = Field(description="Rules whose review is due before this time.")
    owner_ids: list[UserId] = Field(
        default_factory=list, max_length=200, description="Empty means every owner."
    )


class RecertificationTicket(ContractModel):
    ticket_id: TicketId
    business_owner_id: UserId | None
    rule_ids: list[RuleId]


class RecertificationCampaign(ContractModel):
    due_before: AwareDatetime
    tickets: list[RecertificationTicket]
    skipped_rule_ids: list[RuleId] = Field(
        description="Due rules that already have an open recertification ticket."
    )


class RecertificationResult(ContractModel):
    ticket_id: TicketId
    state: str = Field(min_length=1, max_length=64)
    rule_ids: list[RuleId]
    next_review_at: AwareDatetime
