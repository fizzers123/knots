"""The typed story model (LV-011, ADR 0014).

A **story** is one work item of the live demo as data: the ticket it becomes (number,
title, priority, team, source, target stage), the fictional world it needs in the
products (people, groups, shares, hosts, firewall objects), a timeline of product events
relative to a start time, the signals those events must produce, the context sections
enrichment must fill, and the steps the demo people take (LV-020's operators).

YAML keys are camelCase like every contract; offsets are durations such as ``6m10s``,
``-7d`` or ``1h5m`` relative to the story's start.
"""

import re
from datetime import timedelta
from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, PlainSerializer, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import (
    Classification,
    ContextSectionKind,
    Priority,
    TicketType,
)
from vibesoar_contracts.ids import TICKET_PREFIX, EntityId, GroupId, TicketId, UserId
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.workflows import workflow_for

_DURATION = re.compile(r"^(-)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$")


def parse_offset(value: object) -> object:
    """``6m10s`` -> 370 seconds, ``-7d`` -> minus seven days. Other values pass through."""
    if isinstance(value, int) and not isinstance(value, bool):
        return timedelta(seconds=value)
    if not isinstance(value, str):
        return value
    match = _DURATION.match(value.strip())
    if match is None or not any(match.groups()[1:]):
        msg = f"not a duration: {value!r} (use for example 6m10s, -7d, 1h5m)"
        raise ValueError(msg)
    sign, days, hours, minutes, seconds = match.groups()
    delta = timedelta(
        days=int(days or 0),
        hours=int(hours or 0),
        minutes=int(minutes or 0),
        seconds=int(seconds or 0),
    )
    return -delta if sign else delta


def format_offset(value: timedelta) -> str:
    """The inverse of ``parse_offset``: 370 seconds -> ``6m10s``."""
    seconds = int(value.total_seconds())
    sign = "-" if seconds < 0 else ""
    days, rest = divmod(abs(seconds), 86_400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = ((days, "d"), (hours, "h"), (minutes, "m"), (secs, "s"))
    return sign + ("".join(f"{n}{unit}" for n, unit in parts if n) or "0s")


Offset = Annotated[
    timedelta,
    BeforeValidator(parse_offset),
    PlainSerializer(format_offset, return_type=str, when_used="json"),
]
StoryId = Annotated[str, StringConstraints(pattern=r"^(sec|fw|acc|svc)-[a-z]{3}-[0-9]{4,9}$")]
"""The story key: the lower-case ticket id (``sec-inc-48240``)."""
EventKey = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,40}$")]
HostName = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$")]
"""A host as the CMDB names it (``PAY-ZH-T-APP01``)."""
Address = Annotated[str, StringConstraints(min_length=2, max_length=253)]
"""A host name of the CMDB or an IP address."""
Mac = Annotated[str, StringConstraints(pattern=r"^00:00:5E:00:53:[0-9A-F]{2}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Uuid = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
RegimeId = Literal["finma", "ch-isg", "dora"]


class StoryModel(ContractModel):
    """camelCase in YAML, unknown keys rejected, immutable."""


class MembershipSpec(StoryModel):
    group: GroupId
    request: TicketId | None = None
    """The request that granted it; ``None`` is an orphaned membership (no provenance)."""


class PersonSpec(StoryModel):
    """A directory account: a demo person, an anonymous staff login or a technical account."""

    login: UserId
    display_name: str = Field(min_length=1, max_length=120)
    department: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=120)
    office: str = "Zurich"
    entra: bool = True
    """Synced to Entra ID (privileged on-premises accounts are not)."""
    groups: list[MembershipSpec] = Field(default_factory=list, max_length=20)


class GroupSpec(StoryModel):
    id: GroupId
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=300)


class AceSpec(StoryModel):
    group: str = Field(min_length=1, max_length=120)
    rights: Literal["Read", "Modify", "FullControl"]


class ShareSpec(StoryModel):
    id: EntityId
    name: str = Field(min_length=1, max_length=200)
    server: HostName
    path: str = Field(min_length=1, max_length=260)
    acl: list[AceSpec] = Field(min_length=1, max_length=10)
    data_owner: UserId
    request: TicketId | None = None

    @model_validator(mode="after")
    def _share(self) -> "ShareSpec":
        if not self.id.startswith("share:"):
            msg = "a share id starts with share:"
            raise ValueError(msg)
        return self


class DefenderSpec(StoryModel):
    os_platform: Literal["Windows11", "WindowsServer2022", "WindowsServer2012R2", "Linux"]
    group: str = Field(min_length=1, max_length=80)
    user: UserId | None = None
    """The single logged-on user (clients), ``None`` for servers."""
    exposure: Literal["Low", "Medium", "High"] = "Medium"


class NacSpec(StoryModel):
    switch: str = Field(min_length=1, max_length=40)
    port: str = Field(min_length=1, max_length=20)
    vlan: int = Field(ge=1, le=4094)
    mac: Mac
    zone: EntityId | None = None
    """The zone of a VLAN the baseline does not know yet."""
    user: UserId | None = None
    connection: Literal["wired", "wireless", "vpn"] = "wired"
    posture: Literal["Compliant", "NonCompliant", "Unknown"] = "Compliant"


class FindingSpec(StoryModel):
    plugin_id: int = Field(ge=1, le=9_999_999)
    plugin_name: str = Field(min_length=1, max_length=200)
    entity_id: EntityId
    severity: Literal["critical", "high", "medium", "low", "info"]
    cves: list[str] = Field(default_factory=list, max_length=10)
    cvss: float | None = Field(default=None, ge=0, le=10)
    vpr: float | None = Field(default=None, ge=0, le=10)
    exploit_available: bool = False
    first_found: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    installed_version: str | None = None
    fixed_version: str | None = None
    path: str | None = None
    kev: bool = False
    """Listed in the CISA catalogue of known exploited vulnerabilities."""


class TenableSpec(StoryModel):
    operating_system: str = Field(min_length=1, max_length=120)
    acr: int = Field(ge=1, le=10)
    aes: int = Field(ge=0, le=1000)
    last_scan: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    findings: list[FindingSpec] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _found_by_a_scan(self) -> "TenableSpec":
        """A finding is found by a scan: never first found after the host's last scan (the
        planted ``lastFound``). Silver refuses such a finding (``silver-tenable``), so Gold
        would lack it and the vulnerabilities section on Gold would be degraded (NB-092)."""
        late = [f.entity_id for f in self.findings if f.first_found > self.last_scan]
        if late:
            msg = "first found after the host's last scan: " + ", ".join(late)
            raise ValueError(msg)
        return self


class HostSpec(StoryModel):
    """A host of the CMDB (name and IP come from there) and what each product knows."""

    name: HostName
    defender: DefenderSpec | None = None
    nac: NacSpec | None = None
    tenable: TenableSpec | None = None

    @property
    def device(self) -> str:
        return f"device:{self.name.lower()}"


class AddressSpec(StoryModel):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{1,78}$")
    subnet: str = Field(min_length=7, max_length=43)
    comment: str = Field(min_length=1, max_length=255)


class ProvenanceSpec(StoryModel):
    request_ticket_id: TicketId | None = None
    business_owner_id: UserId | None = None
    technical_owner_group_id: GroupId = "network-security"
    reason: str = Field(min_length=1, max_length=500)


class PolicySpec(StoryModel):
    id: int = Field(ge=3, le=999_999)
    name: str = Field(min_length=2, max_length=79)
    src_zone: str
    dst_zone: str
    sources: list[str] = Field(min_length=1, max_length=10)
    destinations: list[str] = Field(min_length=1, max_length=10)
    services: list[str] = Field(min_length=1, max_length=10)
    action: Literal["accept", "deny"]
    comments: str = Field(min_length=1, max_length=255)
    provenance: ProvenanceSpec
    zone: EntityId | None = None
    status: Literal["enable", "disable"] = "enable"
    hits: int = Field(default=0, ge=0)


Disposition = Literal["creates", "joins", "new", "suppressed", "false_positive"]
"""What correlation does with the signal: opens the story's work item, joins it, stays
``new`` (for triage), or a suppression rule closes it."""


class ExpectedSignal(StoryModel):
    """The signal the source item must become (PROD flow or built-in normaliser)."""

    kind: SignalKind
    severity: SignalSeverity
    title: str = Field(min_length=1, max_length=300)
    entity_refs: list[EntityId] = Field(default_factory=list, max_length=50)
    classification: Classification = Classification.INTERNAL
    """As the normaliser emits it; the intake raises it to the source's floor."""
    category: str | None = None
    disposition: Disposition


class EventBase(StoryModel):
    key: EventKey
    at: Offset
    """When the product saw it, relative to the story's start."""


class EndpointEvent(EventBase):
    """A Defender for Endpoint timeline entry (``DeviceEvents`` style)."""

    kind: Literal["endpoint"]
    device: HostName
    action_type: str = Field(min_length=1, max_length=80)
    details: dict[str, JsonValue] = Field(default_factory=dict)
    entities: list[EntityId] = Field(default_factory=list, max_length=20)


class EndpointAlertEvent(EventBase):
    """A Defender for Endpoint alert. Unpublished by default: KNOTS ingests it through
    Defender XDR, so the VS-020 poll of ``defender-endpoint`` must not open a case."""

    kind: Literal["endpoint_alert"]
    device: HostName
    alert_id: str = Field(pattern=r"^[A-Za-z0-9_-]{8,80}$")
    title: str = Field(min_length=1, max_length=300)
    severity: Literal["Informational", "Low", "Medium", "High"]
    category: str = Field(min_length=1, max_length=60)
    threat_family: str | None = None
    techniques: list[str] = Field(default_factory=list, max_length=10)
    evidence: list[dict[str, JsonValue]] = Field(default_factory=list, max_length=20)
    entities: list[EntityId] = Field(default_factory=list, max_length=20)
    publish: bool = False


class IsolationEvent(EventBase):
    kind: Literal["isolation"]
    device: HostName
    comment: str = Field(min_length=1, max_length=300)


class TrafficEvent(EventBase):
    """FortiGate traffic log rows: ``repeat`` sessions, ``every`` apart."""

    kind: Literal["traffic"]
    policy: int = Field(ge=1, le=999_999)
    src: Address
    dst: Address
    port: int = Field(ge=1, le=65535)
    app: str = Field(min_length=1, max_length=60)
    sent_bytes: int = Field(default=4096, ge=0)
    repeat: int = Field(default=1, ge=1, le=60)
    every: Offset = timedelta(minutes=1)


class SignInEvent(EventBase):
    kind: Literal["sign_in"]
    login: UserId
    ip: str = Field(min_length=7, max_length=45)
    success: bool
    risk: Literal["none", "low", "medium", "high"] = "none"
    location: str = Field(min_length=1, max_length=80)


class AttachmentSpec(StoryModel):
    file_name: str = Field(min_length=1, max_length=200)
    file_type: str = Field(min_length=1, max_length=20)
    sha256: Sha256
    file_size: int = Field(ge=1)


class DeliverySpec(StoryModel):
    login: UserId
    network_id: Uuid
    location: Literal["Inbox", "JunkFolder", "Quarantine", "DeletedItems", "PurgedItems"] = "Inbox"


class MailEvent(EventBase):
    """One mail delivered to several mailboxes (Defender for Office 365)."""

    kind: Literal["mail"]
    sender: str = Field(pattern=r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.example$")
    sender_ip: str = Field(min_length=7, max_length=45)
    subject: str = Field(min_length=1, max_length=300)
    internet_message_id: str = Field(pattern=r"^<[\x21-\x3b\x3d\x3f-\x7e]{3,200}>$")
    deliveries: list[DeliverySpec] = Field(min_length=1, max_length=20)
    delivery_action: Literal["Delivered", "Blocked", "Junked"] = "Delivered"
    auth: dict[str, str] = Field(default_factory=dict)
    attachments: list[AttachmentSpec] = Field(default_factory=list, max_length=5)
    urls: list[str] = Field(default_factory=list, max_length=5)
    threat_types: list[str] = Field(default_factory=list, max_length=5)


class SandboxEvent(EventBase):
    """A finished ANY.RUN analysis of a file."""

    kind: Literal["sandbox"]
    sha256: Sha256
    file_name: str = Field(min_length=1, max_length=200)
    file_type: str = Field(min_length=1, max_length=20)
    verdict: Literal["malicious", "suspicious", "no_threats"]
    score: int = Field(ge=0, le=100)
    threat_name: str | None = None
    tags: list[str] = Field(default_factory=list, max_length=10)
    iocs: list[dict[str, JsonValue]] = Field(default_factory=list, max_length=20)
    entities: list[EntityId] = Field(default_factory=list, max_length=20)


class ScenarioEvent(EventBase):
    """An existing scenario of ``vibesoar_connectors_mock`` replayed at this offset."""

    kind: Literal["scenario"]
    name: Literal["sec-inc-48213"]


class SourceEvent(EventBase):
    """An item a signal source publishes: ``delay`` after the product saw it."""

    delay: Offset = timedelta(minutes=2)
    expect: ExpectedSignal


class XdrAlertEvent(SourceEvent):
    kind: Literal["xdr_alert"]
    title: str = Field(min_length=1, max_length=300)
    severity: Literal["informational", "low", "medium", "high", "critical"]
    category: str = Field(min_length=1, max_length=60)
    techniques: list[str] = Field(default_factory=list, max_length=10)
    service_source: str = "microsoftDefenderForEndpoint"
    detection_source: str = "microsoftDefenderForEndpoint"
    devices: list[HostName] = Field(default_factory=list, max_length=5)
    users: list[UserId] = Field(default_factory=list, max_length=5)
    ips: list[str] = Field(default_factory=list, max_length=5)


class SentinelAlertEvent(SourceEvent):
    kind: Literal["sentinel_alert"]
    alert_name: str = Field(min_length=1, max_length=300)
    severity: Literal["Informational", "Low", "Medium", "High"]
    tactic: str = Field(min_length=1, max_length=60)
    techniques: list[str] = Field(default_factory=list, max_length=10)
    accounts: list[UserId] = Field(default_factory=list, max_length=10)
    hosts: list[HostName] = Field(default_factory=list, max_length=5)
    ips: list[str] = Field(default_factory=list, max_length=10)
    compromised_entity: str | None = None


class OfficeAlertEvent(SourceEvent):
    kind: Literal["mdo_alert"]
    name: str = Field(min_length=1, max_length=300)
    severity: Literal["Informational", "Low", "Medium", "High"]
    recipient: UserId
    sender: str = Field(pattern=r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.example$")
    network_message_id: Uuid
    delivery_action: Literal["Delivered", "Blocked", "Junked"] = "Delivered"


class EntraRiskEvent(SourceEvent):
    kind: Literal["entra_risk"]
    risk_event_type: str = Field(pattern=r"^[A-Za-z]{1,64}$")
    risk_level: Literal["none", "low", "medium", "high"]
    login: UserId
    ip: str = Field(min_length=7, max_length=45)
    city: str = Field(min_length=1, max_length=60)
    country: str = Field(pattern=r"^[A-Z]{2}$")
    activity: Literal["signin", "user"] = "signin"
    timing: Literal["realtime", "offline"] = "realtime"


class FortiLogEvent(SourceEvent):
    kind: Literal["faz_log"]
    logtype: Literal["traffic", "ips", "virus", "anomaly"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    attack: str = Field(default="", max_length=200)
    src: Address
    dst: Address
    dstport: int = Field(ge=0, le=65535)
    action: str = Field(min_length=1, max_length=20)
    policyid: int = Field(default=0, ge=0)
    user: UserId | None = None
    devname: str = "fw-zh-01"


class DlpEvent(SourceEvent):
    kind: Literal["dlp_incident"]
    policy_name: str = Field(min_length=1, max_length=200)
    rule_name: str = Field(min_length=1, max_length=200)
    tag: Literal["internal", "confidential", "client_data"]
    channel: Literal["smtp", "usb", "web", "endpoint"]
    action: Literal["logged", "justified", "quarantined", "blocked"]
    severity: int = Field(ge=1, le=4)
    login: UserId
    device: HostName
    destination: str = ""
    match_count: int = Field(ge=1, le=100_000)
    department_code: str = "WM-ZH"


class ReportedMailEvent(SourceEvent):
    kind: Literal["reported_mail"]
    reporter: UserId
    sender: str = Field(pattern=r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.example$")
    subject: str = Field(min_length=1, max_length=300)
    received_before: Offset = timedelta(minutes=10)
    urls: list[str] = Field(default_factory=list, max_length=5)
    attachments: list[AttachmentSpec] = Field(default_factory=list, max_length=5)
    verdict_hint: Literal["phish", "spam", "clean", "unknown"] = "phish"
    auth: dict[str, str] = Field(default_factory=dict)


Event = Annotated[
    EndpointEvent
    | EndpointAlertEvent
    | IsolationEvent
    | TrafficEvent
    | SignInEvent
    | MailEvent
    | SandboxEvent
    | ScenarioEvent
    | XdrAlertEvent
    | SentinelAlertEvent
    | OfficeAlertEvent
    | EntraRiskEvent
    | FortiLogEvent
    | DlpEvent
    | ReportedMailEvent,
    Field(discriminator="kind"),
]
SignalEvent = (
    XdrAlertEvent
    | SentinelAlertEvent
    | OfficeAlertEvent
    | EntraRiskEvent
    | FortiLogEvent
    | DlpEvent
    | ReportedMailEvent
)
SIGNAL_SOURCES: dict[str, str] = {
    "xdr_alert": "defender-xdr",
    "sentinel_alert": "sentinel",
    "mdo_alert": "defender-office",
    "entra_risk": "entra-id-protection",
    "faz_log": "fortianalyzer",
    "dlp_incident": "dlp-gateway",
    "reported_mail": "report-phishing",
}
"""Signal source (``vibesoar_connectors_mock.sources``) of each source event kind."""


class TicketSpec(StoryModel):
    """The work item as the seed shows it today (LV-020 checks the same values)."""

    id: TicketId
    type: TicketType
    title: str = Field(min_length=1, max_length=300)
    priority: Priority
    classification: Classification
    team: GroupId
    """The assignment group at the target stage."""
    assignee: UserId | None = None
    """The assignee at the target stage."""
    source: str | None = None
    """``tickets.source``: the connector that opened it, ``portal``, or ``None``."""
    seed_source: str | None = None
    """The seed's source where the live one differs (a product without a live source)."""
    parent_id: TicketId | None = None
    requester: UserId | None = None
    services: list[str] = Field(default_factory=list, max_length=10)
    watchers: list[UserId] = Field(default_factory=list, max_length=10)
    description_md: str = Field(default="", max_length=10_000)
    cid_fields: list[str] = Field(default_factory=list, max_length=5)

    @property
    def number(self) -> int:
        return int(self.id.rsplit("-", 1)[1])


class CreationSpec(StoryModel):
    """How the work item comes to be in the live demo."""

    by: Literal["signal", "detection", "operator"]
    """``signal``: the signal intake correlates a source item into it; ``detection``: the
    VS-020 poll of Defender for Endpoint; ``operator``: a demo person creates it."""
    actor: UserId
    """``vibesoar`` for ``signal`` and ``detection``, else the person."""
    signal: EventKey | None = None
    """The timeline event whose signal opens it (``signal``)."""
    routed_team: GroupId | None = None
    """Where detection routing puts it (``routing.yaml``)."""
    routed_priority: Priority | None = None
    title: str | None = None
    """The title KNOTS gives it; an operator renames it when it differs from the seed's."""
    seed_actor: str | None = None
    """The seed's creator where the live one differs."""


class StepSpec(StoryModel):
    """One thing a demo person does in the UI (LV-020's operators execute it)."""

    action: Literal[
        "create",
        "portal_report",
        "convert",
        "assign",
        "transition",
        "comment",
        "update",
        "reporting_decision",
        "reporting_submission",
        "run_action",
    ]
    actor: UserId
    after: Offset = timedelta(0)
    """When the seed shows it, relative to the work item's creation (pacing only)."""
    type: TicketType | None = None
    """``create``, ``portal_report`` and ``convert``: these fields up to ``ticket_id``."""
    title: str | None = None
    priority: Priority | None = None
    classification: Classification | None = None
    team: GroupId | None = None
    description_md: str | None = None
    parent_id: TicketId | None = None
    requester: UserId | None = None
    category: str | None = None
    """``portal_report``: the portal's report category."""
    ticket_id: TicketId | None = None
    """``portal_report``: the report it creates; ``convert``: the report converted."""
    assignee: UserId | None = None
    """``assign``."""
    state: str | None = None
    """``transition``."""
    text_md: str | None = None
    """``comment``, with ``entity_ref``."""
    entity_ref: EntityId | None = None
    regime: RegimeId | None = None
    """``reporting_decision`` and ``reporting_submission``: these fields up to ``reference``."""
    applies: bool | None = None
    criteria: list[str] = Field(default_factory=list, max_length=10)
    rationale: str | None = None
    rule: Literal["initial", "full", "completion", "intermediate", "final"] | None = None
    reference: str | None = None
    action_id: str | None = Field(default=None, pattern=r"^[a-z]+\.[a-z_]+$")
    """``run_action``, with ``params``: an action of the catalog on the work item (dry run,
    confirm, approval)."""
    params: dict[str, JsonValue] | None = None

    @model_validator(mode="after")
    def _fields(self) -> "StepSpec":
        needs: dict[str, tuple[str, ...]] = {
            "create": ("type", "title", "priority", "team"),
            "portal_report": ("category", "ticket_id"),
            "convert": ("ticket_id", "title", "priority", "team"),
            "assign": (),
            "transition": ("state",),
            "comment": ("text_md",),
            "update": (),
            "reporting_decision": ("regime", "applies", "rationale"),
            "reporting_submission": ("regime", "rule", "reference"),
            "run_action": ("action_id", "params"),
        }
        missing = [name for name in needs[self.action] if getattr(self, name) is None]
        if missing:
            msg = f"{self.action} needs {', '.join(missing)}"
            raise ValueError(msg)
        if self.action == "assign" and self.assignee is None and self.team is None:
            msg = "assign needs an assignee or a team"
            raise ValueError(msg)
        if self.action == "update" and self.title is None and self.priority is None:
            msg = "update needs a title or a priority"
            raise ValueError(msg)
        return self


class Story(StoryModel):
    id: StoryId
    summary: str = Field(min_length=1, max_length=500)
    ticket: TicketSpec
    creation: CreationSpec
    stage: str = Field(pattern=r"^[a-z_]{2,40}$")
    """The target state: the last state the seed shows."""
    requires: list[StoryId] = Field(default_factory=list, max_length=5)
    """Stories planted before this one whose world it reuses."""
    people: list[PersonSpec] = Field(default_factory=list, max_length=30)
    groups: list[GroupSpec] = Field(default_factory=list, max_length=10)
    shares: list[ShareSpec] = Field(default_factory=list, max_length=5)
    hosts: list[HostSpec] = Field(default_factory=list, max_length=10)
    addresses: list[AddressSpec] = Field(default_factory=list, max_length=10)
    policies: list[PolicySpec] = Field(default_factory=list, max_length=10)
    timeline: list[Event] = Field(default_factory=list, max_length=80)
    sections: list[ContextSectionKind] = Field(default_factory=list, max_length=7)
    """Context sections enrichment must fill (``ok`` and non-empty)."""
    references: list[EntityId] = Field(default_factory=list, max_length=10)
    """Entities KNOTS itself must note in the work item's activity: a system note with
    this ``entityRef`` (GP-001: the effective firewall rule with provenance that the
    network enrichment finds). Comments do not count, they carry no ``entityRef`` live."""
    steps: list[StepSpec] = Field(default_factory=list, max_length=60)
    notes: list[str] = Field(default_factory=list, max_length=10)
    """Where the live story deviates from the seed, and why."""

    @property
    def ticket_id(self) -> str:
        return self.ticket.id

    @property
    def signal_events(self) -> list[SignalEvent]:
        return [
            event
            for event in self.timeline
            if isinstance(
                event,
                XdrAlertEvent
                | SentinelAlertEvent
                | OfficeAlertEvent
                | EntraRiskEvent
                | FortiLogEvent
                | DlpEvent
                | ReportedMailEvent,
            )
        ]

    @property
    def operators(self) -> list[str]:
        """The demo people who act, in order of their first step."""
        return list(dict.fromkeys(step.actor for step in self.steps))

    @property
    def first(self) -> timedelta:
        """The earliest product event (history such as an install days before)."""
        return min((event.at for event in self.timeline), default=timedelta(0))

    @property
    def signals_from(self) -> timedelta:
        """The earliest observation of a signal (where correlation windows begin)."""
        return min((event.at for event in self.signal_events), default=timedelta(0))

    @property
    def duration(self) -> timedelta:
        """From the start to the last publication (so ``start = now - duration`` puts no
        item in the future)."""
        ends = [timedelta(0)]
        for event in self.timeline:
            end = event.at
            if isinstance(event, SourceEvent):
                end += event.delay
            if isinstance(event, TrafficEvent):
                end += event.every * (event.repeat - 1)
            if isinstance(event, ScenarioEvent):
                end += timedelta(minutes=21)
            ends.append(end)
        return max(ends)

    def event(self, key: str) -> Event:
        for event in self.timeline:
            if event.key == key:
                return event
        msg = f"{self.id}: no timeline event {key!r}"
        raise KeyError(msg)

    @model_validator(mode="after")
    def _consistent(self) -> "Story":
        problems: list[str] = []
        if self.id != self.ticket.id.lower():
            problems.append("the story id is the lower-case ticket id")
        prefix = self.ticket.id.rsplit("-", 1)[0]
        if TICKET_PREFIX.get(self.ticket.type) != prefix:
            problems.append(f"{self.ticket.id} is not a {self.ticket.type.value}")
        states = workflow_for(self.ticket.type).states
        if self.stage not in states:
            problems.append(f"stage {self.stage} is not a state of {self.ticket.type.value}")
        for step in self.steps:
            if step.action == "transition" and step.state not in states:
                problems.append(f"transition to unknown state {step.state}")
        keys = [event.key for event in self.timeline]
        if len(keys) != len(set(keys)):
            problems.append("timeline keys must be unique")
        creating = [e.key for e in self.signal_events if e.expect.disposition == "creates"]
        if self.creation.by == "signal":
            if creating != [self.creation.signal]:
                problems.append("exactly the creation signal has disposition creates")
            if self.creation.actor != "vibesoar":
                problems.append("a signal-created work item is created by vibesoar")
        elif creating:
            problems.append("only a signal-created story has a creating signal")
        if self.creation.by == "operator" and (
            not self.steps or self.steps[0].action not in ("create", "portal_report")
        ):
            problems.append("an operator story starts with create or portal_report")
        if "vibesoar" in self.operators:
            problems.append("vibesoar never acts as an operator")
        if self.ticket.parent_id is not None and self.ticket.parent_id == self.ticket.id:
            problems.append("a ticket is not its own parent")
        if problems:
            raise ValueError(f"{self.id}: " + "; ".join(problems))
        return self
