"""The data contract of every capability: the Gold datasets KNOTS needs (ADR 0021
section 1, NB9, NB-001).

A capability is a data product. Its contract (:class:`CapabilityContract`) names the
**Gold datasets** (:class:`GoldDataset`) its consumers read: a record model, the
classification of every field, the entity kinds the records reference and a freshness
target. The capability's ``gold.ipynb`` must emit exactly these records; the Gold store
validates every record strictly against its model (NB-013), and the sync refuses a Gold
output outside the contract (NB-015). A new field is a release, as a new action kind.

The fields are written from today's consumers; each record model's docstring names the
code its fields come from. Entities stay resolved once by KNOTS code: records reference
entity ids, never resolve them. ``orchestration`` has no contract: it works on KNOTS' own
work items (ADR 0021 section 1).

Gold records that keep their Silver shape reuse the Silver model
(``vibesoar_contracts.silver``): ``indicators``, ``identities``, ``sessions``,
``nac_hosts``, ``sample_verdicts``, ``services``,
``vulnerabilities``, ``detection_events`` and ``external_risk``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from enum import StrEnum
from typing import Annotated, Final

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.datasets import (
    CID,
    CONFIDENTIAL,
    HR_RESTRICTED,
    DatasetSchema,
    FieldClassification,
    RecordDataset,
    RecordLayer,
    classified,
    dataset_schema,
)
from vibesoar_contracts.decisions import DecisionRef, FallbackReason, Technique
from vibesoar_contracts.enums import Capability, Classification, EntityKind
from vibesoar_contracts.ids import (
    ConnectorId,
    EntityId,
    ProviderId,
    Slug,
    TicketId,
    Uuid,
    entity_kind_of,
)
from vibesoar_contracts.signals import MAX_ENTITY_REFS, SignalSeverity
from vibesoar_contracts.silver import (
    MAX_RULE_OBJECTS,
    AccountRecord,
    FirewallRuleRecord,
    IndicatorRecord,
    NacHostRecord,
    RiskAlertRecord,
    SampleVerdictRecord,
    ServiceRecord,
    SessionRecord,
    SilverEvent,
    VulnerabilityRecord,
)

MAX_TECHNIQUES: Final = 50
"""As ``vibesoar_worker.detection.models.Alert.techniques``."""


def _kind(entity_id: str | None, kinds: frozenset[EntityKind], what: str) -> None:
    if entity_id is not None and entity_kind_of(entity_id) not in {k.value for k in kinds}:
        msg = f"{what} is an entity of kind " + " or ".join(sorted(k.value for k in kinds))
        raise ValueError(msg)


class AlertRecord(ContractModel):
    """``detection.alerts``: the record correlation reads (ND12). Today's
    ``vibesoar_worker.detection.models.Alert`` field for field (``provider``,
    ``externalId``, ``via``, ``capability``, ``title``, ``severity``, ``occurredAt``,
    ``entityIds``, ``primaryEntityId``, ``category``, ``techniques``, ``ruleId``,
    ``decisionId``, ``decidedBy``, ``fallbackReason``; ``AlertSeverity`` has the values of
    ``SignalSeverity``), plus the correlation fields of the stored ``Signal``
    (``signalId``, ``classification``, ``testing``). Signals themselves stay Silver
    (ADR 0019)."""

    provider: ProviderId
    external_id: str = Field(min_length=1, max_length=200, pattern=r"^[^\s]+$")
    via: ConnectorId
    capability: Capability = Capability.DETECTION
    title: str = Field(min_length=1, max_length=300)
    severity: SignalSeverity
    occurred_at: AwareDatetime
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=MAX_ENTITY_REFS)
    primary_entity_id: EntityId | None = None
    category: Slug | None = None
    techniques: list[Technique] = Field(default_factory=list, max_length=MAX_TECHNIQUES)
    rule_id: Slug | None = None
    decision_id: Uuid | None = None
    decided_by: DecisionRef | None = None
    fallback_reason: FallbackReason | None = None
    signal_id: Uuid | None = Field(
        default=None, description="The Silver signal it came from; absent for KNOTS rules."
    )
    classification: Classification = Classification.INTERNAL
    testing: bool = False

    @model_validator(mode="after")
    def _primary_is_listed(self) -> "AlertRecord":
        if self.primary_entity_id is not None and self.primary_entity_id not in self.entity_ids:
            msg = "primary_entity_id must be one of entity_ids"
            raise ValueError(msg)
        return self


RightName = Annotated[str, StringConstraints(pattern=r"^[\x20-\x7e]{1,64}$")]
"""A right as the product names it (an ACE's ``rights``, ``Modify``): 1 to 64 printable ASCII
characters, kept verbatim, because the ``access`` section shows it as the product does."""
MAX_RIGHTS: Final = 20


class ShareGrant(ContractModel):
    """One ACE of a share as the product sends it: its rights, a name or a list of names
    (``acl[].rights``, NB-041)."""

    rights: RightName | list[RightName] = Field(
        union_mode="left_to_right", description="A name, or a list of 1 to 20 names."
    )
    position: int = Field(ge=0, le=10_000, description="The ACE's place in the share's ACL.")

    @model_validator(mode="after")
    def _bounded(self) -> "ShareGrant":
        if isinstance(self.rights, list) and not 1 <= len(self.rights) <= MAX_RIGHTS:
            msg = "a list of rights names 1 to 20 rights"
            raise ValueError(msg)
        return self


class MembershipKind(StrEnum):
    GROUP = "group"
    """A user or group is a member of a group (``user_groups``)."""
    SHARE_ACCESS = "share_access"
    """A group has rights on a share (the share's ACL, ``enrichment.sections._shares``)."""
    APPLICATION = "application"
    """A user may use an application (a published desktop application)."""


class MembershipRecord(ContractModel):
    """``identity.memberships``: groups, roles, applications and the rights groups hold.
    Fields from the ``user_groups`` query kind (``vibesoar_connector_sdk.kinds.directory.
    Membership``: ``groupId``, ``groupName``, ``grantedByRequestId``) and the ``access``
    section (``vibesoar_worker.enrichment.sections.fetch_access`` and ``_shares``:
    ``resourceId``, ``name``, ``acl[].group``, ``acl[].rights``, ``requestTicketId``,
    ``dataOwnerId``). ``memberName`` is the member as the product names it (an ACE names its
    group by name, ``acl[].group``); ``rights`` are the product's own names, verbatim (NB-041)."""

    source_id: ConnectorId
    kind: MembershipKind
    member_id: EntityId
    member_name: str | None = Field(default=None, min_length=1, max_length=300)
    target_id: EntityId
    target_name: str | None = Field(default=None, max_length=300)
    rights: list[RightName] = Field(default_factory=list, max_length=MAX_RIGHTS)
    grants: list[ShareGrant] = Field(
        default_factory=list,
        max_length=MAX_RIGHTS,
        description="Share access: each ACE of the group, in the ACL's order, as sent.",
    )
    granted_by_request_id: TicketId | None = Field(
        default=None, description="The request that granted it; absent: orphaned."
    )
    data_owner_id: EntityId | None = None
    position: int | None = Field(
        default=None, ge=0, description="Share access: the share's place in its read."
    )
    seen_at: AwareDatetime | None = Field(
        default=None, description="The inventory read the membership was last in."
    )

    @model_validator(mode="after")
    def _kinds(self) -> "MembershipRecord":
        member = {
            MembershipKind.GROUP: frozenset({EntityKind.USER, EntityKind.GROUP}),
            MembershipKind.SHARE_ACCESS: frozenset({EntityKind.GROUP}),
            MembershipKind.APPLICATION: frozenset({EntityKind.USER, EntityKind.GROUP}),
        }[self.kind]
        target = {
            MembershipKind.GROUP: frozenset({EntityKind.GROUP}),
            MembershipKind.SHARE_ACCESS: frozenset({EntityKind.SHARE}),
            MembershipKind.APPLICATION: frozenset({EntityKind.APPLICATION}),
        }[self.kind]
        _kind(self.member_id, member, "member_id")
        _kind(self.target_id, target, "target_id")
        _kind(self.data_owner_id, frozenset({EntityKind.USER}), "data_owner_id")
        if (self.rights or self.grants) and self.kind is not MembershipKind.SHARE_ACCESS:
            msg = "only share access has rights"
            raise ValueError(msg)
        return self


class GoldAccountRecord(AccountRecord):
    """``identity.identities``: the Silver account and the inventory read it was last in
    (``seenAt``) with its place there (``position``), so a consumer reads the directory as
    its latest read shows it, in its order (NB-041)."""

    seen_at: AwareDatetime = Field(description="The inventory read the account was last in.")
    position: int | None = Field(default=None, ge=0, description="Its place in that read.")


class GoldFirewallRuleRecord(FirewallRuleRecord):
    """``firewall_policy.firewall_rules``: the Silver rule plus what the firewall gateway's
    ``Inventory`` keeps of the inventory item and its policy (NB-042): the item's
    ``displayName``, the FortiOS interface names (``srcintf``, ``dstintf``), the
    ``firewall`` name, whether the product reported a ``provenance`` and its ``createdAt``,
    and the rule's place in the latest read (``position``, ``seenAt``)."""

    display_name: str = Field(min_length=1, max_length=300)
    source_interfaces: list[str] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    destination_interfaces: list[str] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    firewall: str = Field(default="", max_length=64)
    provenance_reported: bool = False
    created_at: AwareDatetime | None = None
    position: int = Field(ge=0)
    seen_at: AwareDatetime = Field(description="The inventory read the rule was last in.")


class ZoneRecord(ContractModel):
    """``firewall_policy.zones``: from ``vibesoar_api.firewall.fortigate.FortiGateZone``
    (``entityId``, ``displayName``, ``network``), with its place in the read it was last in
    (NB-042; a zone without them is in no read the firewall gateway shows)."""

    source_id: ConnectorId
    zone_id: EntityId
    display_name: str = Field(min_length=1, max_length=300)
    network: str | None = Field(default=None, max_length=43)
    position: int | None = Field(default=None, ge=0, description="Its place in its read.")
    seen_at: AwareDatetime | None = Field(
        default=None, description="The inventory read the zone was last in."
    )

    @model_validator(mode="after")
    def _kinds(self) -> "ZoneRecord":
        _kind(self.zone_id, frozenset({EntityKind.ZONE}), "zone_id")
        return self


class RulebaseReadRecord(ContractModel):
    """``firewall_policy.rulebase_reads``: the latest inventory read of a firewall
    (``vibesoar_api.firewall.gateway.Inventory.rejected``): when it was made and how many
    of its rule and zone items the gateway's models refuse (Silver rejects them)."""

    source_id: ConnectorId
    observed_at: AwareDatetime
    rejected: int = Field(ge=0)


class UserActivityKind(StrEnum):
    """The observations of ``vibesoar_worker.ueba.models.Observations``."""

    SIGN_IN = "sign_in"
    FILE_ACTIVITY = "file_activity"
    HR_SIGNAL = "hr_signal"
    MALWARE_ALERT = "malware_alert"


class HrSignalKind(StrEnum):
    """``vibesoar_worker.ueba.models.HrSignalKind``."""

    NOTICE_PERIOD = "notice_period"
    ROLE_CHANGE = "role_change"


class UserActivityRecord(ContractModel):
    """``ueba.user_activity``: one observation of a user the built-in scorer reads.
    From ``vibesoar_worker.ueba.collect`` (``Observations``): ``SignIn`` (``at``, ``city``,
    ``success``), ``DailyFileActivity`` (``day``, ``filesRead``), ``HrSignal`` (``kind``,
    ``effectiveFrom``, ``effectiveTo``; restricted, need-to-know ``hr``,
    ``vibesoar_worker.ueba.restricted``) and ``MalwareAlert`` (``alertId``, ``deviceName``,
    ``threat``, ``at``). Sign-ins come from Identity's ``silver-entra-id`` (NB2). A sign-in
    keeps the UPN it was made with (``userPrincipalName``: UEBA attributes sign-ins to a
    directory user by it, as ``Collector._sign_ins``); a malware alert keeps the device's
    name as UEBA shows it (``deviceName``, ``Collector._malware``) (NB-041)."""

    source_id: ConnectorId
    activity_id: str = Field(min_length=1, max_length=200, pattern=r"^[\x21-\x7e]+$")
    user_id: EntityId
    kind: UserActivityKind
    at: AwareDatetime | None = None
    day: date | None = None
    city: str | None = Field(default=None, max_length=200)
    success: bool | None = None
    user_principal_name: str | None = Field(default=None, max_length=320)
    files_read: int | None = Field(default=None, ge=0)
    hr_signal: HrSignalKind | None = None
    effective_from: date | None = None
    effective_to: date | None = None
    alert_id: str | None = Field(default=None, max_length=200)
    device_id: EntityId | None = None
    device_name: str | None = Field(default=None, min_length=1, max_length=253)
    threat: str | None = Field(default=None, max_length=200)
    seen_at: AwareDatetime | None = Field(
        default=None, description="A malware alert: the device read its owner comes from."
    )
    listed_at: AwareDatetime | None = Field(
        default=None, description="A malware alert: the alerts read it was last listed in."
    )
    position: int | None = Field(
        default=None, ge=0, description="A malware alert: its place in that read."
    )

    @model_validator(mode="after")
    def _shape(self) -> "UserActivityRecord":
        _kind(self.user_id, frozenset({EntityKind.USER}), "user_id")
        _kind(self.device_id, frozenset({EntityKind.DEVICE}), "device_id")
        given = {
            name
            for name in (
                "at",
                "day",
                "city",
                "success",
                "user_principal_name",
                "files_read",
                "hr_signal",
                "effective_from",
                "effective_to",
                "alert_id",
                "device_id",
                "device_name",
                "threat",
                "seen_at",
                "listed_at",
                "position",
            )
            if getattr(self, name) is not None
        }
        allowed, required = _ACTIVITY_SHAPES[self.kind]
        if not required <= given or not given <= allowed:
            msg = f"a {self.kind.value} names exactly its own fields"
            raise ValueError(msg)
        return self


_ACTIVITY_SHAPES: Final[dict[UserActivityKind, tuple[frozenset[str], frozenset[str]]]] = {
    UserActivityKind.SIGN_IN: (
        frozenset({"at", "city", "success", "user_principal_name"}),
        frozenset({"at", "success"}),
    ),
    UserActivityKind.FILE_ACTIVITY: (
        frozenset({"day", "files_read"}),
        frozenset({"day", "files_read"}),
    ),
    UserActivityKind.HR_SIGNAL: (
        frozenset({"hr_signal", "effective_from", "effective_to"}),
        frozenset({"hr_signal", "effective_from"}),
    ),
    UserActivityKind.MALWARE_ALERT: (
        frozenset(
            {
                "at",
                "alert_id",
                "device_id",
                "device_name",
                "threat",
                "seen_at",
                "listed_at",
                "position",
            }
        ),
        frozenset({"at", "alert_id", "device_id"}),
    ),
}
"""Per kind: the fields it may have and the fields it must have."""


class ActivityReadRecord(ContractModel):
    """``ueba.activity_reads``: per source, the read the latest ``user_activity`` of that
    source comes from (``observedAt``), so a consumer leaves out what that read no longer
    holds, even when it holds nothing (NB-041)."""

    source_id: ConnectorId
    observed_at: AwareDatetime


class PeerBaselineRecord(ContractModel):
    """``ueba.peer_baselines``: per peer group and metric, members, samples and the
    percentiles of the daily counts. From ``ueba.peer_baseline``
    (``vibesoar_connector_sdk.kinds.lakehouse.PeerBaseline``: ``peerGroupId``, ``metric``,
    ``members``, ``samples``, ``p50``, ``p90``, ``p99``) and the window of
    ``vibesoar_worker.ueba.collect.PeerBaselines`` (``since``, ``until``). Counts only, never
    a person's own values."""

    source_id: ConnectorId
    peer_group_id: EntityId
    metric: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    since: date
    until: date
    members: int = Field(ge=0)
    samples: int = Field(ge=0)
    p50: int = Field(ge=0)
    p90: int = Field(ge=0)
    p99: int = Field(ge=0)

    @model_validator(mode="after")
    def _ordered(self) -> "PeerBaselineRecord":
        _kind(self.peer_group_id, frozenset({EntityKind.GROUP}), "peer_group_id")
        if not self.p50 <= self.p90 <= self.p99:
            msg = "percentiles are ordered"
            raise ValueError(msg)
        if self.until < self.since:
            msg = "the window ends after it starts"
            raise ValueError(msg)
        return self


@dataclass(frozen=True, kw_only=True)
class GoldDataset(RecordDataset):
    """One Gold dataset of a capability's contract."""

    capability: Capability
    freshness: timedelta
    """The freshness target: the newest record is at most this old."""

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.layer is not RecordLayer.GOLD:
            msg = f"dataset {self.name}: a Gold dataset is in the Gold layer"
            raise ValueError(msg)
        if self.freshness <= timedelta(0):
            msg = f"dataset {self.name}: the freshness target is positive"
            raise ValueError(msg)
        if self.capability is Capability.ORCHESTRATION:
            msg = "orchestration has no Gold datasets"
            raise ValueError(msg)

    @property
    def ref(self) -> str:
        """``gold.<capability>.<name>`` as a notebook declares it."""
        return f"gold.{self.capability.value}.{self.name}"

    def schema(self) -> DatasetSchema:
        return dataset_schema(self, int(self.freshness.total_seconds()))


@dataclass(frozen=True)
class SilverInput:
    """A Silver dataset of another capability's source that this capability reads (NB2:
    a product is fetched once, in its home capability)."""

    source: str
    dataset: str


@dataclass(frozen=True)
class CapabilityContract:
    """What one capability needs: its Gold datasets, its home sources and the Silver of
    other capabilities it reads."""

    capability: Capability
    datasets: tuple[GoldDataset, ...]
    home_sources: tuple[str, ...]
    """The products fetched in this capability (``capability.yaml`` ``sources``)."""
    silver_inputs: tuple[SilverInput, ...] = ()

    def __post_init__(self) -> None:
        names = [d.name for d in self.datasets]
        if not names or len(set(names)) != len(names):
            msg = f"{self.capability.value}: at least one dataset, each name once"
            raise ValueError(msg)
        if any(d.capability is not self.capability for d in self.datasets):
            msg = f"{self.capability.value}: every dataset is of this capability"
            raise ValueError(msg)
        if len(set(self.home_sources)) != len(self.home_sources):
            msg = f"{self.capability.value}: a home source is listed once"
            raise ValueError(msg)

    def dataset(self, name: str) -> GoldDataset:
        """The dataset ``name``; ``KeyError`` if the contract has none of that name."""
        for d in self.datasets:
            if d.name == name:
                return d
        raise KeyError(name)


def _gold(
    capability: Capability,
    name: str,
    record: type[ContractModel],
    key: tuple[str, ...],
    kinds: frozenset[EntityKind],
    freshness: timedelta,
    description: str,
    sources: tuple[str, ...],
    **overrides: FieldClassification,
) -> GoldDataset:
    return GoldDataset(
        name=name,
        layer=RecordLayer.GOLD,
        record=record,
        key=key,
        classifications=classified(record, **overrides),
        entity_kinds=frozenset(k.value for k in kinds),
        description=description,
        sources=sources,
        capability=capability,
        freshness=freshness,
    )


C = Capability
K = EntityKind
MINUTE: Final = timedelta(minutes=1)
HOUR: Final = timedelta(hours=1)

ENTRA_ID_SIGN_IN_RISK_EVENTS: Final = SilverInput(source="entra-id", dataset="events")
"""The Entra ID sign-in risk events KNOTS Simple Detection's rules read
(``entra-id/risk_detection``), fetched once in Identity's home (NB2)."""

DETECTION: Final = CapabilityContract(
    capability=C.DETECTION,
    datasets=(
        _gold(
            C.DETECTION,
            "alerts",
            AlertRecord,
            ("provider", "externalId"),
            frozenset({K.USER, K.DEVICE, K.IP, K.DOMAIN, K.FILE, K.PROCESS, K.MAIL}),
            5 * MINUTE,
            "One record per product alert or KNOTS detection: what correlation reads.",
            ("vibesoar_worker.detection.models.Alert", "vibesoar_contracts.signals.Signal"),
            title=CONFIDENTIAL,
            entityIds=CONFIDENTIAL,
            primaryEntityId=CONFIDENTIAL,
        ),
        _gold(
            C.DETECTION,
            "detection_events",
            SilverEvent,
            ("sourceId", "eventId"),
            frozenset({K.USER, K.DEVICE, K.PROCESS, K.FILE, K.IP}),
            5 * MINUTE,
            "The events the KNOTS Simple Detection rules read.",
            ("vibesoar_worker.detection.simple.context_of", "vibesoar_worker.detection.sigma"),
            entityRefs=CONFIDENTIAL,
            payload=CID,
        ),
        _gold(
            C.DETECTION,
            "indicators",
            IndicatorRecord,
            ("sourceId", "entityId"),
            frozenset({K.IP, K.DOMAIN, K.FILE}),
            HOUR,
            "Indicators of compromise from the TI platform, the endpoint product and the "
            "active, matchable CTI indicators of the TAXII sources (ADR 0030 CT3).",
            (
                "query kind intel.indicator",
                "query kind endpoint.indicators",
                "query kind cti.objects",
            ),
            value=CONFIDENTIAL,
        ),
    ),
    home_sources=(
        "sentinel",
        "defender-xdr",
        "defender-office",
        "defender-endpoint",
        "entra-id-protection",
        "fortianalyzer",
        "dlp-gateway",
        "report-phishing",
        "threat-intel",
        "taxii-cti",
    ),
    silver_inputs=(ENTRA_ID_SIGN_IN_RISK_EVENTS,),
)

IDENTITY: Final = CapabilityContract(
    capability=C.IDENTITY,
    datasets=(
        _gold(
            C.IDENTITY,
            "identities",
            GoldAccountRecord,
            ("sourceId", "userId"),
            frozenset({K.USER}),
            15 * MINUTE,
            "People and their accounts, with their state.",
            ("ueba.collect.Collector._directory", "enrichment.sections.fetch_access"),
            displayName=CONFIDENTIAL,
            userPrincipalName=CONFIDENTIAL,
            title=CONFIDENTIAL,
            riskLevel=CONFIDENTIAL,
            riskState=CONFIDENTIAL,
        ),
        _gold(
            C.IDENTITY,
            "memberships",
            MembershipRecord,
            ("sourceId", "kind", "memberId", "targetId"),
            frozenset({K.USER, K.GROUP, K.SHARE, K.APPLICATION}),
            15 * MINUTE,
            "Group memberships, share rights and applications, with the request that granted them.",
            ("query kind directory.user_groups", "enrichment.sections._shares"),
            memberName=CONFIDENTIAL,
            targetName=CONFIDENTIAL,
        ),
        _gold(
            C.IDENTITY,
            "sessions",
            SessionRecord,
            ("sourceId", "sessionId"),
            frozenset({K.USER, K.DEVICE, K.IP}),
            15 * MINUTE,
            "Users' virtual desktop sessions.",
            ("query kind citrix.sessions",),
            clientDeviceId=CONFIDENTIAL,
            clientIpId=CONFIDENTIAL,
        ),
    ),
    home_sources=("active-directory", "entra-id", "citrix"),
)

FIREWALL_POLICY: Final = CapabilityContract(
    capability=C.FIREWALL_POLICY,
    datasets=(
        _gold(
            C.FIREWALL_POLICY,
            "firewall_rules",
            GoldFirewallRuleRecord,
            ("sourceId", "ruleId"),
            frozenset({K.FIREWALL_RULE, K.ZONE, K.DEVICE}),
            15 * MINUTE,
            "Firewall rules with the request that created them, owner and reason.",
            (
                "vibesoar_api.firewall.gateway.InventoryPolicy",
                "vibesoar_contracts.entities.Provenance",
            ),
            reason=CONFIDENTIAL,
            comments=CONFIDENTIAL,
        ),
        _gold(
            C.FIREWALL_POLICY,
            "zones",
            ZoneRecord,
            ("sourceId", "zoneId"),
            frozenset({K.ZONE}),
            HOUR,
            "Firewall zones and their networks.",
            ("vibesoar_api.firewall.fortigate.FortiGateZone",),
        ),
        _gold(
            C.FIREWALL_POLICY,
            "rulebase_reads",
            RulebaseReadRecord,
            ("sourceId",),
            frozenset(),
            15 * MINUTE,
            "The latest rulebase read of each firewall and its rejected items.",
            ("vibesoar_api.firewall.gateway.Inventory",),
        ),
        _gold(
            C.FIREWALL_POLICY,
            "nac_hosts",
            NacHostRecord,
            ("sourceId", "deviceId"),
            frozenset({K.DEVICE, K.IP, K.ZONE}),
            15 * MINUTE,
            "Where hosts are connected and whether they are quarantined.",
            ("query kind nac.host",),
        ),
    ),
    home_sources=("fortigate", "fortinac"),
)

UEBA: Final = CapabilityContract(
    capability=C.UEBA,
    datasets=(
        _gold(
            C.UEBA,
            "user_activity",
            UserActivityRecord,
            ("sourceId", "activityId"),
            frozenset({K.USER, K.DEVICE}),
            HOUR,
            "Sign-ins, file activity, HR signals and malware on a user's own device.",
            (
                "vibesoar_worker.ueba.collect.Collector.collect",
                "vibesoar_worker.ueba.models.Observations",
            ),
            city=CONFIDENTIAL,
            userPrincipalName=CONFIDENTIAL,
            hrSignal=HR_RESTRICTED,
            effectiveFrom=HR_RESTRICTED,
            effectiveTo=HR_RESTRICTED,
            threat=CONFIDENTIAL,
        ),
        _gold(
            C.UEBA,
            "peer_baselines",
            PeerBaselineRecord,
            ("sourceId", "peerGroupId", "metric"),
            frozenset({K.GROUP}),
            24 * HOUR,
            "Per peer group and metric, the percentiles of the daily counts.",
            ("vibesoar_worker.ueba.collect.PeerBaselines", "query kind lakehouse.peer_baseline"),
        ),
        _gold(
            C.UEBA,
            "activity_reads",
            ActivityReadRecord,
            ("sourceId",),
            frozenset(),
            HOUR,
            "Per source, the read the latest user activity of that source comes from.",
            ("vibesoar_worker.ueba.collect.Collector.collect",),
        ),
        _gold(
            C.UEBA,
            "external_risk",
            RiskAlertRecord,
            ("sourceId", "alertId"),
            frozenset({K.USER}),
            HOUR,
            "An external UEBA product's alerts about users, each with the product's own risk"
            " score and the rules behind it: a second, named score, never blended (FT-021).",
            ("vibesoar_contracts.silver.RiskAlertRecord", "Exabeam Threat Center AlertDto"),
            alertName=CONFIDENTIAL,
            rules=CONFIDENTIAL,
        ),
    ),
    home_sources=("databricks-lakehouse", "exabeam"),
    silver_inputs=(
        SilverInput(source="entra-id", dataset="cloud_accounts"),
        SilverInput(source="entra-id", dataset="cloud_sign_ins"),
        SilverInput(source="defender-endpoint", dataset="endpoint_threats"),
        SilverInput(source="defender-endpoint", dataset="endpoint_machines"),
    ),
)

SANDBOX: Final = CapabilityContract(
    capability=C.SANDBOX,
    datasets=(
        _gold(
            C.SANDBOX,
            "sample_verdicts",
            SampleVerdictRecord,
            ("sourceId", "fileId"),
            frozenset({K.FILE, K.IP, K.DOMAIN}),
            10 * MINUTE,
            "The sandbox's verdict on a file.",
            ("query kind sandbox.analysis",),
            mainObject=CONFIDENTIAL,
            droppedFiles=CONFIDENTIAL,
        ),
    ),
    home_sources=("anyrun",),
)

TICKETING: Final = CapabilityContract(
    capability=C.TICKETING,
    datasets=(
        _gold(
            C.TICKETING,
            "services",
            ServiceRecord,
            ("sourceId", "serviceId"),
            frozenset({K.SERVICE}),
            HOUR,
            "Services with owner and criticality.",
            ("vibesoar_worker.inventory.models.ServiceRecord",),
            ownerName=CONFIDENTIAL,
        ),
        _gold(
            C.TICKETING,
            "vulnerabilities",
            VulnerabilityRecord,
            ("sourceId", "deviceId", "vulnerabilityId"),
            frozenset({K.DEVICE, K.VULNERABILITY, K.APPLICATION}),
            24 * HOUR,
            "Vulnerabilities on devices.",
            ("query kind vuln.asset_vulnerabilities",),
        ),
    ),
    home_sources=("servicenow-cmdb", "tenable"),
)

CAPABILITY_CONTRACTS: Final[Mapping[Capability, CapabilityContract]] = {
    c.capability: c for c in (DETECTION, IDENTITY, FIREWALL_POLICY, UEBA, SANDBOX, TICKETING)
}
"""The contract of every capability except ``orchestration``."""
NO_CONTRACT: Final = frozenset({Capability.ORCHESTRATION})
"""Capabilities without Gold datasets: they work on KNOTS' own work items."""


def gold_dataset(capability: Capability, name: str) -> GoldDataset:
    """The Gold dataset ``name`` of ``capability``; ``KeyError`` if there is none."""
    return CAPABILITY_CONTRACTS[capability].dataset(name)


def contract_problems(
    contracts: Mapping[Capability, CapabilityContract] = CAPABILITY_CONTRACTS,
) -> list[str]:
    """Why ``contracts`` (the shipped ones by default) are not complete: a capability other
    than ``orchestration`` without a contract, a source homed twice, a Silver input of an
    unhomed source. Empty when they are complete."""
    problems: list[str] = []
    for capability in Capability:
        if capability in NO_CONTRACT:
            if capability in contracts:
                problems.append(f"{capability.value} has a contract but needs none")
        elif capability not in contracts:
            problems.append(f"{capability.value} has no contract")
    homes = [s for c in contracts.values() for s in c.home_sources]
    twice = sorted({s for s in homes if homes.count(s) > 1})
    if twice:
        problems.append("sources homed twice: " + ", ".join(twice))
    for contract in contracts.values():
        for silver_input in contract.silver_inputs:
            if silver_input.source in contract.home_sources:
                problems.append(f"{contract.capability.value} reads its own source as input")
            elif silver_input.source not in homes:
                problems.append(f"{contract.capability.value} reads an unhomed source")
    return problems


class DatasetFreshnessStatus(StrEnum):
    WITHIN = "within"
    LATE = "late"
    UNKNOWN = "unknown"
    """No record yet (a Gold notebook not in PROD, or the switch is ``legacy``)."""


class DatasetFreshness(ContractModel):
    """How fresh one Gold dataset is against its target (``getCapability``)."""

    dataset: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    target_seconds: int = Field(ge=1)
    age_seconds: int | None = Field(
        default=None, ge=0, description="Age of the newest record; absent without records."
    )
    newest_at: AwareDatetime | None = None
    status: DatasetFreshnessStatus
    late_source_ids: list[ConnectorId] = Field(
        default_factory=list, max_length=20, description="The sources that hold it back."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "DatasetFreshness":
        if (self.age_seconds is None) != (self.newest_at is None):
            msg = "age_seconds and newest_at are set together"
            raise ValueError(msg)
        if self.age_seconds is None:
            expected = DatasetFreshnessStatus.UNKNOWN
        elif self.age_seconds > self.target_seconds:
            expected = DatasetFreshnessStatus.LATE
        else:
            expected = DatasetFreshnessStatus.WITHIN
        if self.status is not expected:
            msg = "the status follows from the age and the target"
            raise ValueError(msg)
        if self.late_source_ids and self.status is not DatasetFreshnessStatus.LATE:
            msg = "only a late dataset names the sources that hold it back"
            raise ValueError(msg)
        return self
