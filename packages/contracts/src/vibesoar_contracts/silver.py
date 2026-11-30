"""The Silver schemas: what KNOTS makes of a product's Bronze items (ADR 0021 section 5,
ND10, NB-001).

A Silver notebook (``capabilities/<capability>/silver-<source>.ipynb``) reads the sealed
Bronze items of its source and emits records of these models:

- the four **generic** records every Silver notebook may emit: :class:`SilverSignal` (the
  fields of today's ``SignalRecord``, which stays in ``vibesoar_worker.signals.normalisers.
  base``; a test compares the two field by field), :class:`EntityObservation` (an entity as
  ``knots.emit_entity`` takes it), :class:`InventoryObservation` (an inventory item) and
  :class:`SilverEvent` (an event a rule or a Gold notebook reads);
- the **per-source datasets** of the ten new Silver notebooks of
  ``docs/history/notebooks/NOTEBOOKS_BACKLOG.md`` section 1.3 (:data:`SOURCE_DATASETS`),
  stored in ``silver_records`` (NB-013).

The eight moved normalise flows keep their runtime and emit :class:`SilverSignal` and
:class:`EntityObservation` as today (``knots.emit_signal``, ``knots.emit_entity``); the
intake still validates signals with ``SignalRecord`` and then ``Signal``.

Fields hold what today's consumers read, with the source of each field in the class
docstring. No secret, no credential, no raw payload beyond what Bronze already holds.
"""

from enum import StrEnum
from typing import Annotated, Final

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.cti import (
    TLP_FLOOR,
    StixId,
    TaxiiCollectionId,
    is_stix_id,
    stix_type_of,
)
from vibesoar_contracts.cti import (
    Tlp as Tlp,
)
from vibesoar_contracts.datasets import (
    CONFIDENTIAL,
    DatasetName,
    FieldClassification,
    RecordDataset,
    RecordLayer,
    classified,
)
from vibesoar_contracts.decisions import Technique
from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.ids import (
    ConnectorId,
    EntityId,
    ServiceId,
    Slug,
    UserId,
    entity_kind_of,
)
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.signals import MAX_ENTITY_REFS, SignalKind, SignalSeverity

ExternalId = Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,200}$")]
"""Printable ASCII without spaces: the item's id in the product (``SignalRecord``)."""

MAX_TECHNIQUES: Final = 20
"""As ``vibesoar_worker.signals.normalisers.base.MAX_TECHNIQUES``."""
MAX_ATTRIBUTES: Final = 64
MAX_LIST: Final = 100
MAX_RULE_OBJECTS: Final = 4096
"""Objects per list of a firewall rule; ``fortigate.FortiGatePolicy`` sets no limit."""


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _kind(entity_id: str | None, kinds: frozenset[EntityKind], what: str) -> None:
    if entity_id is not None and entity_kind_of(entity_id) not in {k.value for k in kinds}:
        msg = f"{what} is an entity of kind " + " or ".join(sorted(k.value for k in kinds))
        raise ValueError(msg)


class SilverSignal(ContractModel):
    """One signal a Silver notebook emits for one Bronze item (``knots.emit_signal``).

    Field for field ``vibesoar_worker.signals.normalisers.base.SignalRecord``: no ``id``,
    ``sourceId``, ``receivedAt``, ``ticketId`` or ``disposition``, the intake sets those. The
    intake keeps cleaning ``title`` to plain text (``SignalRecord``) and then validates the
    contract ``Signal``."""

    external_id: ExternalId
    kind: SignalKind
    severity: SignalSeverity
    title: str = Field(min_length=1, max_length=300)
    observed_at: AwareDatetime
    entity_refs: list[EntityId] = Field(default_factory=list, max_length=MAX_ENTITY_REFS)
    classification: Classification = Classification.INTERNAL
    category: Slug | None = None
    techniques: list[Technique] = Field(default_factory=list, max_length=MAX_TECHNIQUES)


class EntityObservation(ContractModel):
    """One entity a Silver notebook saw (``knots.emit_entity``, the contract ``Entity``).
    KNOTS code resolves it into the entity graph; the notebook never writes the graph."""

    id: EntityId
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)
    attributes: dict[str, JsonValue] = Field(default_factory=dict, max_length=MAX_ATTRIBUTES)
    sources: list[ConnectorId] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _id_matches_kind(self) -> "EntityObservation":
        if entity_kind_of(self.id) != self.kind.value:
            msg = "the id's kind is the entity's kind"
            raise ValueError(msg)
        return self


class InventoryObservation(ContractModel):
    """One inventory item of a source (``vibesoar_connector_sdk.InventoryItem``: what the
    inventory sync, UEBA and the firewall gateway read from ``fetch_inventory()`` today)."""

    source_id: ConnectorId
    entity_id: EntityId
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)
    attributes: dict[str, JsonValue] = Field(default_factory=dict, max_length=MAX_ATTRIBUTES)
    observed_at: AwareDatetime
    position: int | None = Field(
        default=None,
        ge=0,
        description="The item's place in its read (0 first), as fetch_inventory() returns it.",
    )

    @model_validator(mode="after")
    def _id_matches_kind(self) -> "InventoryObservation":
        if entity_kind_of(self.entity_id) != self.kind.value:
            msg = "the id's kind is the item's kind"
            raise ValueError(msg)
        return self


class SilverEvent(ContractModel):
    """One event of a source that a rule or a Gold notebook reads (``vibesoar_connector_sdk.
    ConnectorEvent`` as ``vibesoar_worker.detection.simple.context_of`` hands it to the
    Simple Detection rules: ``sourceId``, ``kind``, ``eventId``, ``occurredAt``,
    ``entityRefs``, ``payload``)."""

    source_id: ConnectorId
    kind: str = Field(min_length=1, max_length=100)
    event_id: str = Field(min_length=1, max_length=256)
    occurred_at: AwareDatetime
    entity_refs: list[EntityId] = Field(default_factory=list, max_length=MAX_ENTITY_REFS)
    payload: dict[str, JsonValue] = Field(default_factory=dict)


class DeviceRecord(ContractModel):
    """A managed device (Defender for Endpoint's machines). Fields from what
    ``vibesoar_worker.enrichment.sections.fetch_endpoint`` and UEBA's ``_malware`` read:
    ``computerDnsName``, ``osPlatform``, ``healthStatus``, ``riskScore``,
    ``isolationState``, ``lastIpAddress``, ``loggedOnUsers``."""

    source_id: ConnectorId
    device_id: EntityId
    machine_id: ExternalId
    display_name: str = Field(min_length=1, max_length=300)
    os_platform: str | None = Field(default=None, max_length=100)
    health_status: str | None = Field(default=None, max_length=50)
    risk_score: str | None = Field(default=None, max_length=50)
    isolated: bool | None = None
    last_ip_id: EntityId | None = None
    logged_on_user_ids: list[EntityId] = Field(default_factory=list, max_length=MAX_LIST)
    last_seen_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _kinds(self) -> "DeviceRecord":
        _kind(self.device_id, frozenset({EntityKind.DEVICE}), "device_id")
        _kind(self.last_ip_id, frozenset({EntityKind.IP}), "last_ip_id")
        for user in self.logged_on_user_ids:
            _kind(user, frozenset({EntityKind.USER}), "a logged-on user")
        _unique(self.logged_on_user_ids, "logged_on_user_ids")
        return self


AlertId = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[^\s]+$")]
"""Any id without whitespace, at most 200 characters: what the detection poll's ``Alert``
keeps (``vibesoar_worker.detection.models.Alert.external_id``)."""
MAX_ALERT_TECHNIQUES: Final = 50
"""As ``Alert.techniques``: Silver keeps every technique the detection poll keeps."""


class EndpointAlertRecord(ContractModel):
    """One alert of the endpoint product as the detection poll keeps it
    (``vibesoar_worker.detection.normalize.normalize_defender``, the default provider):
    the fields of ``vibesoar_worker.detection.models.Alert`` that come from the product.
    Never stricter than that parser (NB-036): the id is any id without whitespace and up to
    50 techniques are kept. ``SilverSignal`` stays ``SignalRecord`` field by field: it is
    what the signal intake accepts, which this alert never passes through."""

    source_id: ConnectorId
    external_id: AlertId
    title: str = Field(min_length=1, max_length=300)
    severity: SignalSeverity
    occurred_at: AwareDatetime
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=MAX_ENTITY_REFS)
    category: Slug | None = None
    techniques: list[Technique] = Field(default_factory=list, max_length=MAX_ALERT_TECHNIQUES)


class EndpointThreatRecord(ContractModel):
    """What an alert of the endpoint product says about its threat and its machine: what
    UEBA's own-device check reads (``vibesoar_worker.ueba.payloads.DefenderAlert``:
    ``id``, ``machineId``, ``alertCreationTime``, ``category``, ``threatFamilyName``,
    ``classification``, with its limits; ``category`` as the product names it), and its
    place among the alerts of the read it was in (``position``, ``seenAt``): the product's
    order. An alert that reader refuses has no record (NB-041). A dataset of its own, so
    :class:`EndpointAlertRecord` stays exactly what the detection poll keeps."""

    source_id: ConnectorId
    external_id: AlertId
    machine_id: str = Field(min_length=1, max_length=100)
    at: AwareDatetime
    category: str | None = Field(default=None, max_length=100)
    threat_family_name: str | None = Field(default=None, max_length=100)
    classification: str | None = Field(default=None, max_length=100)
    position: int | None = Field(
        default=None, ge=0, description="The alert's place among the alerts of its read."
    )
    seen_at: AwareDatetime | None = Field(default=None, description="The read it was in.")


class MachineLogonRecord(ContractModel):
    """A managed machine as UEBA's own-device check reads it
    (``vibesoar_worker.ueba.payloads.DefenderMachine``: ``id``, ``computerDnsName``,
    ``loggedOnUsers[].accountName``, with its limits; the names as the product sends them),
    and the inventory read it was in (``seenAt``, NB-041). A machine that reader refuses has
    no record. A dataset of its own, so :class:`DeviceRecord` stays what it is."""

    source_id: ConnectorId
    machine_id: str = Field(min_length=1, max_length=100)
    device_id: EntityId
    computer_dns_name: str = Field(max_length=253)
    logged_on_users: list[Annotated[str, StringConstraints(max_length=100)]] = Field(
        default_factory=list, max_length=MAX_LIST
    )
    seen_at: AwareDatetime

    @model_validator(mode="after")
    def _kinds(self) -> "MachineLogonRecord":
        _kind(self.device_id, frozenset({EntityKind.DEVICE}), "device_id")
        return self


class IndicatorType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    FILE_SHA256 = "file_sha256"


class IndicatorAction(StrEnum):
    """What the endpoint product does on a match (Defender for Endpoint indicators)."""

    ALERT = "alert"
    BLOCK = "block"
    ALLOW = "allow"


class IndicatorRecord(ContractModel):
    """An indicator of compromise: Silver of the threat intelligence platform, and Gold
    ``detection.indicators``. Fields from the ``indicator`` query kind
    (``vibesoar_connectors_mock.threat_intel``: ``value``, ``type``, ``labels``,
    ``malwareFamily``, ``confidence``, ``tlp``, ``firstSeen``, ``lastSeen``) and the
    ``indicators`` query kind of Defender for Endpoint (``action``, ``expirationTime``)."""

    source_id: ConnectorId
    entity_id: EntityId
    indicator_type: IndicatorType
    value: str = Field(min_length=1, max_length=2048)
    labels: list[Slug] = Field(default_factory=list, max_length=20)
    malware_family: str | None = Field(default=None, max_length=200)
    confidence: int | None = Field(default=None, ge=0, le=100)
    tlp: Tlp | None = None
    action: IndicatorAction | None = None
    first_seen: AwareDatetime | None = None
    last_seen: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _entity(self) -> "IndicatorRecord":
        kind = {
            IndicatorType.IP: EntityKind.IP,
            IndicatorType.DOMAIN: EntityKind.DOMAIN,
            IndicatorType.FILE_SHA256: EntityKind.FILE,
        }[self.indicator_type]
        _kind(self.entity_id, frozenset({kind}), "entity_id")
        if self.first_seen and self.last_seen and self.last_seen < self.first_seen:
            msg = "last_seen is not before first_seen"
            raise ValueError(msg)
        return self


MAX_CTI_VALUES: Final = 100
MAX_CTI_ALIASES: Final = 20
MAX_CTI_REFS: Final = 1000
_HASH_LENGTHS: Final = {"md5": 32, "sha1": 40, "sha256": 64}
_HEX: Final = frozenset("0123456789abcdef")
CtiVocabulary = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]
"""An open STIX vocabulary value (``indicator_types``, ``report_types``, ``pattern_type``)."""
CveId = Annotated[str, StringConstraints(pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")]


class CtiValueKind(StrEnum):
    """The object paths of the supported STIX patterns (CT2)."""

    IPV4 = "ipv4-addr"
    IPV6 = "ipv6-addr"
    DOMAIN = "domain-name"
    URL = "url"
    """Its host becomes a ``domain:`` entity, the URL an attribute (no URL entity kind)."""
    SHA256 = "sha256"
    MD5 = "md5"
    SHA1 = "sha1"
    EMAIL = "email-addr"
    """Kept as an attribute of the sender domain."""


CTI_VALUE_ENTITY: Final = {
    CtiValueKind.IPV4: EntityKind.IP,
    CtiValueKind.IPV6: EntityKind.IP,
    CtiValueKind.DOMAIN: EntityKind.DOMAIN,
    CtiValueKind.URL: EntityKind.DOMAIN,
    CtiValueKind.SHA256: EntityKind.FILE,
    CtiValueKind.MD5: EntityKind.FILE,
    CtiValueKind.SHA1: EntityKind.FILE,
    CtiValueKind.EMAIL: EntityKind.DOMAIN,
}
"""The entity kind each value upserts in the graph (CT3)."""


class NotMatchableReason(StrEnum):
    """Why an indicator is kept with ``matchable: false`` (CT2). Supported is a single
    comparison, or an ``OR`` of single comparisons, with ``=`` on the paths of
    :class:`CtiValueKind`; anything else is one of these."""

    PATTERN_TYPE_NOT_STIX = "pattern_type_not_stix"
    """``sigma``, ``yara``, ``snort``, ``suricata``, ``pcre``: not imported in this run."""
    OPERATOR_NOT_SUPPORTED = "operator_not_supported"
    """``AND``, ``FOLLOWEDBY``."""
    QUALIFIER_NOT_SUPPORTED = "qualifier_not_supported"
    """``WITHIN``, ``REPEATS``, ``START ... STOP``."""
    OBJECT_PATH_NOT_SUPPORTED = "object_path_not_supported"
    COMPARISON_NOT_SUPPORTED = "comparison_not_supported"
    """``!=``, ``LIKE``, ``MATCHES``, ``IN``, ``ISSUBSET``, ``NOT`` and the like."""
    PATTERN_INVALID = "pattern_invalid"
    VALUE_INVALID = "value_invalid"
    TOO_MANY_VALUES = "too_many_values"


class CtiIndicatorValue(ContractModel):
    """One value of a matchable pattern and the entity it names."""

    kind: CtiValueKind
    value: str = Field(min_length=1, max_length=2048, pattern=r"^[^\s]+$")
    entity_id: EntityId

    @model_validator(mode="after")
    def _entity(self) -> "CtiIndicatorValue":
        _kind(self.entity_id, frozenset({CTI_VALUE_ENTITY[self.kind]}), "entity_id")
        length = _HASH_LENGTHS.get(self.kind.value)
        if length is not None and (len(self.value) != length or not set(self.value) <= _HEX):
            msg = f"a {self.kind.value} hash is {length} lowercase hex digits"
            raise ValueError(msg)
        return self


def _stix_refs(values: list[str], of_type: str | None, what: str) -> None:
    _unique(values, what)
    if of_type is not None and any(stix_type_of(v) != of_type for v in values):
        msg = f"{what} are {of_type} ids"
        raise ValueError(msg)


def _cti_common(
    stix_id: str,
    of_type: str,
    original_ids: list[str],
    tlp: Tlp | None,
    classification: Classification,
    producer_id: str | None,
) -> None:
    if not is_stix_id(stix_id, of_type=of_type):
        msg = f"stix_id is a {of_type} id"
        raise ValueError(msg)
    _stix_refs(original_ids, of_type, "original_ids")
    if stix_id in original_ids:
        msg = "original_ids are the producer's ids, not the served one"
        raise ValueError(msg)
    if tlp is Tlp.RED:
        msg = "TLP:RED is refused at Silver (tlp_red_refused)"
        raise ValueError(msg)
    floor = TLP_FLOOR[tlp] if tlp is not None else Classification.INTERNAL
    order = list(Classification)
    if order.index(classification) < order.index(floor):
        msg = "the classification is at least the TLP's floor"
        raise ValueError(msg)
    if producer_id is not None and stix_type_of(producer_id) != "identity":
        msg = "producer_id is an identity id"
        raise ValueError(msg)


class CtiIndicatorRecord(ContractModel):
    """A STIX 2.1 ``indicator`` of a TAXII collection, one row per version (``modified``):
    Silver keeps the history, the newest version from the source wins, also an un-revoke
    (Q8). Fields from the served object (ADR 0030 CT2): the id the instance serves
    (``stixId``, the one a sighting references) with the producer's ids a platform kept
    (``originalIds``, aliases), ``pattern`` and ``patternType``, ``matchable`` with its
    reason, the values and their entities, the TLP and the KNOTS classification it gives
    (CT4: RED never accepted, the mapping only raises), ``confidence`` as given (absent
    stays absent), ``validFrom`` and ``validUntil`` as served, ``revoked``, the producer
    (``created_by_ref`` and its identity's name) and the collection."""

    source_id: ConnectorId
    instance_id: Slug
    collection_id: TaxiiCollectionId
    stix_id: StixId
    original_ids: list[StixId] = Field(default_factory=list, max_length=MAX_CTI_ALIASES)
    version: AwareDatetime
    created: AwareDatetime | None = None
    name: str | None = Field(default=None, max_length=500)
    pattern: str = Field(min_length=1, max_length=4096)
    pattern_type: CtiVocabulary
    matchable: bool
    not_matchable_reason: NotMatchableReason | None = None
    values: list[CtiIndicatorValue] = Field(default_factory=list, max_length=MAX_CTI_VALUES)
    indicator_types: list[CtiVocabulary] = Field(default_factory=list, max_length=20)
    tlp: Tlp | None = None
    classification: Classification
    other_marking_refs: list[StixId] = Field(default_factory=list, max_length=20)
    """Statement and PAP markings: kept and shown, never interpreted (CT4)."""
    confidence: int | None = Field(default=None, ge=0, le=100)
    valid_from: AwareDatetime
    valid_until: AwareDatetime | None = None
    revoked: bool = False
    producer_id: StixId | None = None
    producer_name: str | None = Field(default=None, min_length=1, max_length=200)
    related_refs: list[StixId] = Field(default_factory=list, max_length=MAX_CTI_REFS)
    """Reports, malware and vulnerabilities linked by ``indicates`` or ``related-to``."""

    @model_validator(mode="after")
    def _consistent(self) -> "CtiIndicatorRecord":
        _cti_common(
            self.stix_id,
            "indicator",
            self.original_ids,
            self.tlp,
            self.classification,
            self.producer_id,
        )
        _stix_refs(self.other_marking_refs, "marking-definition", "other_marking_refs")
        _unique(self.related_refs, "related_refs")
        if self.matchable != (self.not_matchable_reason is None):
            msg = "exactly an indicator that is not matchable has a reason"
            raise ValueError(msg)
        if self.matchable and (not self.values or self.pattern_type != "stix"):
            msg = "a matchable indicator is a stix pattern with values"
            raise ValueError(msg)
        if not self.matchable and self.values:
            msg = "an indicator that is not matchable has no values"
            raise ValueError(msg)
        if self.valid_until is not None and self.valid_until <= self.valid_from:
            msg = "valid_until is later than valid_from"
            raise ValueError(msg)
        return self

    def active_at(self, now: AwareDatetime) -> bool:
        """Matches at ``now``: matchable, not revoked, within its validity (CT2)."""
        return (
            self.matchable
            and not self.revoked
            and self.valid_from <= now
            and (self.valid_until is None or now < self.valid_until)
        )


class CtiSoftware(ContractModel):
    """A ``software`` object a report references: ``product:<name> = <version>`` (CT5)."""

    name: str = Field(min_length=1, max_length=200)
    version: str | None = Field(default=None, min_length=1, max_length=100)


class CtiReportRecord(ContractModel):
    """A STIX 2.1 ``report`` of a TAXII collection, one row per version: an advisory
    candidate when its collection is marked ``advisories: true`` (CT5). ``cveIds`` come
    from the referenced ``vulnerability`` objects (``external_references`` with
    ``source_name: cve``), ``software`` from the referenced ``software`` objects; the
    description is plain text, sanitized like every description where it is shown."""

    source_id: ConnectorId
    instance_id: Slug
    collection_id: TaxiiCollectionId
    advisories: bool = False
    stix_id: StixId
    original_ids: list[StixId] = Field(default_factory=list, max_length=MAX_CTI_ALIASES)
    version: AwareDatetime
    created: AwareDatetime | None = None
    name: str = Field(min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=20_000)
    published: AwareDatetime | None = None
    report_types: list[CtiVocabulary] = Field(default_factory=list, max_length=20)
    object_refs: list[StixId] = Field(default_factory=list, max_length=MAX_CTI_REFS)
    cve_ids: list[CveId] = Field(default_factory=list, max_length=MAX_LIST)
    software: list[CtiSoftware] = Field(default_factory=list, max_length=MAX_LIST)
    tlp: Tlp | None = None
    classification: Classification
    other_marking_refs: list[StixId] = Field(default_factory=list, max_length=20)
    confidence: int | None = Field(default=None, ge=0, le=100)
    revoked: bool = False
    producer_id: StixId | None = None
    producer_name: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _consistent(self) -> "CtiReportRecord":
        _cti_common(
            self.stix_id,
            "report",
            self.original_ids,
            self.tlp,
            self.classification,
            self.producer_id,
        )
        _stix_refs(self.other_marking_refs, "marking-definition", "other_marking_refs")
        _unique(self.object_refs, "object_refs")
        _unique(self.cve_ids, "cve_ids")
        return self


class AccountKind(StrEnum):
    DIRECTORY = "directory"
    """An on-premises directory account (Active Directory)."""
    CLOUD = "cloud"
    """A cloud identity (Entra ID)."""


class RiskLevel(StrEnum):
    """Entra ID's risk levels (``riskLevel``, ``riskLevelDuringSignIn``)."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AccountRecord(ContractModel):
    """One account of a person: Silver of Active Directory and Entra ID, and Gold
    ``identity.identities``. Fields from ``vibesoar_worker.ueba.collect`` (directory users:
    ``sAMAccountName``, ``displayName``, ``userPrincipalName``, ``department``, ``office``;
    Entra accounts matched by UPN), the ``user`` query kinds (``enabled``, ``riskLevel``,
    ``riskState``) and the ``access`` section's account fields
    (``vibesoar_worker.enrichment.sections._ACCOUNT_FIELDS``: ``title``, ``pwdLastSet``,
    ``mustChangePasswordAtNextLogon``)."""

    source_id: ConnectorId
    user_id: EntityId
    login: UserId | None = Field(
        default=None, description="Absent: a cloud identity without a KNOTS login (a guest)."
    )
    account_kind: AccountKind
    display_name: str = Field(min_length=1, max_length=300)
    user_principal_name: str | None = Field(default=None, max_length=1024)
    department: str | None = Field(default=None, max_length=200)
    office: str | None = Field(default=None, max_length=200)
    title: str | None = Field(default=None, max_length=200)
    enabled: bool | None = None
    password_last_set_at: AwareDatetime | None = None
    must_change_password: bool | None = None
    risk_level: RiskLevel | None = None
    risk_state: str | None = Field(default=None, max_length=50)

    @model_validator(mode="after")
    def _user(self) -> "AccountRecord":
        _kind(self.user_id, frozenset({EntityKind.USER}), "user_id")
        if self.account_kind is AccountKind.DIRECTORY and (self.risk_level or self.risk_state):
            msg = "risk is a cloud identity's"
            raise ValueError(msg)
        if self.account_kind is AccountKind.DIRECTORY and self.login is None:
            msg = "a directory account has a login"
            raise ValueError(msg)
        return self


class SignInRecord(ContractModel):
    """One sign-in (Entra ID ``sign_ins``): what UEBA's ``_sign_ins`` (``createdDateTime``,
    ``location.city``, ``status.errorCode``) and the identity section (``ipAddress``,
    ``riskLevelDuringSignIn``) read."""

    source_id: ConnectorId
    sign_in_id: str = Field(min_length=1, max_length=256)
    user_id: EntityId
    user_principal_name: str | None = Field(
        default=None, max_length=320, description="The key UEBA attributes sign-ins by."
    )
    at: AwareDatetime
    success: bool
    city: str | None = Field(default=None, max_length=200)
    ip_id: EntityId | None = None
    risk_level: RiskLevel | None = None

    @model_validator(mode="after")
    def _kinds(self) -> "SignInRecord":
        _kind(self.user_id, frozenset({EntityKind.USER}), "user_id")
        _kind(self.ip_id, frozenset({EntityKind.IP}), "ip_id")
        return self


class SessionState(StrEnum):
    ACTIVE = "active"
    DISCONNECTED = "disconnected"
    ENDED = "ended"


class SessionRecord(ContractModel):
    """One user session on a virtual desktop: Silver of Citrix and Gold
    ``identity.sessions``. Fields from the ``sessions`` query kind
    (``vibesoar_connectors_mock.citrix``: ``sessionKey``, ``userName``, ``machineName``,
    ``clientName``, ``clientAddress``, ``applicationsInUse``, ``startTime``, ``endTime``,
    ``sessionState``, ``protocol``)."""

    source_id: ConnectorId
    session_id: ExternalId
    user_id: EntityId
    host_id: EntityId | None = Field(default=None, description="The desktop's host.")
    client_device_id: EntityId | None = None
    client_ip_id: EntityId | None = None
    applications: list[str] = Field(default_factory=list, max_length=50)
    state: SessionState
    protocol: str | None = Field(default=None, max_length=20)
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _consistent(self) -> "SessionRecord":
        _kind(self.user_id, frozenset({EntityKind.USER}), "user_id")
        _kind(self.host_id, frozenset({EntityKind.DEVICE}), "host_id")
        _kind(self.client_device_id, frozenset({EntityKind.DEVICE}), "client_device_id")
        _kind(self.client_ip_id, frozenset({EntityKind.IP}), "client_ip_id")
        if (self.state is SessionState.ENDED) != (self.ended_at is not None):
            msg = "an ended session, and only an ended session, has ended_at"
            raise ValueError(msg)
        if self.ended_at is not None and self.ended_at < self.started_at:
            msg = "a session ends after it starts"
            raise ValueError(msg)
        return self


class RuleAction(StrEnum):
    ACCEPT = "accept"
    DENY = "deny"


class FirewallRuleRecord(ContractModel):
    """One firewall rule with its provenance link: Silver of FortiGate and Gold
    ``firewall_policy.firewall_rules``. Fields from ``vibesoar_api.firewall.gateway.
    InventoryPolicy`` and ``fortigate.FortiGatePolicy`` (``policyid``, ``name``, ``srcintf``,
    ``dstintf``, ``srcaddr``, ``dstaddr``, ``service``, ``action``, ``status``,
    ``comments``, ``hitCount``, ``lastHit``, ``firewall``) and its ``provenance``
    (``requestTicketId``, ``businessOwnerId``, ``technicalOwnerGroupId``, ``reason``, as the
    contract ``Provenance``)."""

    source_id: ConnectorId
    rule_id: EntityId
    policy_id: int = Field(ge=0, le=999_999)
    name: str = Field(min_length=1, max_length=200)
    firewall_id: EntityId | None = None
    source_zone_ids: list[EntityId] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    destination_zone_ids: list[EntityId] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    source_addresses: list[str] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    destination_addresses: list[str] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    services: list[str] = Field(min_length=1, max_length=MAX_RULE_OBJECTS)
    action: RuleAction
    enabled: bool
    comments: str = Field(default="", max_length=1023)
    hit_count: int = Field(default=0, ge=0)
    last_hit_at: AwareDatetime | None = None
    request_ticket_id: str | None = Field(
        default=None,
        max_length=64,
        description="As the firewall holds it; not a ticket id: an orphaned rule, which needs"
        " recertification (enrichment.sections.ticket_link).",
    )
    business_owner_id: str | None = Field(default=None, max_length=64)
    technical_owner_group_id: str | None = Field(default=None, max_length=64)
    reason: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def _kinds(self) -> "FirewallRuleRecord":
        _kind(self.rule_id, frozenset({EntityKind.FIREWALL_RULE}), "rule_id")
        _kind(self.firewall_id, frozenset({EntityKind.DEVICE}), "firewall_id")
        for zone in [*self.source_zone_ids, *self.destination_zone_ids]:
            _kind(zone, frozenset({EntityKind.ZONE}), "a zone")
        return self


class InventoryReadRecord(ContractModel):
    """One inventory read of a source, empty or not (``silver.inventory_reads``, NB-042):
    when it was made (``observedAt``, the read time its ``silver.inventory`` items carry) and
    how many items it held. Written in the same transaction as the read's items, so a
    consumer tells a read that held nothing apart from no read at all (a firewall without
    rules: ``fetch_inventory()`` returns ``[]`` and the gateway an empty ``Inventory``)."""

    source_id: ConnectorId
    observed_at: AwareDatetime
    items: int = Field(ge=0)


class NacHostRecord(ContractModel):
    """Where a host is connected: Silver of FortiNAC and Gold ``firewall_policy.nac_hosts``.
    Fields from the ``host`` query kind (``vibesoar_connector_sdk.kinds.nac.Host``:
    ``ipAddress``, ``zoneId``, ``vlan``, ``quarantined``, ``switch``, ``port``,
    ``posture``)."""

    source_id: ConnectorId
    device_id: EntityId
    ip_id: EntityId | None = None
    zone_id: EntityId | None = None
    vlan: int | None = Field(default=None, ge=0)
    quarantined: bool | None = None
    switch: str | None = Field(default=None, max_length=300)
    port: str | None = Field(default=None, max_length=300)
    posture: str | None = Field(default=None, max_length=300)

    @model_validator(mode="after")
    def _kinds(self) -> "NacHostRecord":
        _kind(self.device_id, frozenset({EntityKind.DEVICE}), "device_id")
        _kind(self.ip_id, frozenset({EntityKind.IP}), "ip_id")
        _kind(self.zone_id, frozenset({EntityKind.ZONE}), "zone_id")
        return self


class SampleVerdict(StrEnum):
    """ANY.RUN's verdicts, as ``vibesoar_worker.enrichment.sections._VERDICT_RANK`` ranks them."""

    NO_THREATS = "no_threats"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
SandboxText = Annotated[str, StringConstraints(max_length=200)]


class SandboxObject(ContractModel):
    """The analysed object as the report names it (``mainObject``)."""

    filename: str | None = Field(default=None, max_length=255)
    sha256: Sha256 | None = None
    type: str | None = Field(default=None, max_length=50)


class SandboxTechnique(ContractModel):
    """A MITRE ATT&CK technique as the report lists it (``mitre``), not normalised."""

    id: str = Field(max_length=20)
    name: str | None = Field(default=None, max_length=200)


class DroppedFile(ContractModel):
    filename: str | None = Field(default=None, max_length=255)
    sha256: Sha256 | None = None


class DnsAnswer(ContractModel):
    domain: str = Field(min_length=1, max_length=253)
    ip: str | None = Field(default=None, max_length=45)


class SandboxConnection(ContractModel):
    ip: str = Field(min_length=1, max_length=45)
    port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=20)


class SandboxNetwork(ContractModel):
    dns: list[DnsAnswer] | None = Field(default=None, max_length=MAX_LIST)
    connections: list[SandboxConnection] | None = Field(default=None, max_length=MAX_LIST)


class SandboxIoc(ContractModel):
    type: str = Field(min_length=1, max_length=20)
    value: str = Field(min_length=1, max_length=2048)


class SampleVerdictRecord(ContractModel):
    """The sandbox's verdict on a file: Silver of ANY.RUN and Gold
    ``sandbox.sample_verdicts``. Fields from the ``analysis`` query kind
    (``vibesoar_connector_sdk.kinds.sandbox.Analysis``: ``verdict``, ``score``,
    ``threatName``, ``reportRef``; the mock's ``taskId``, ``completedAt``, ``mitre``), and
    the rest of the report the enrichment's sandbox section shows (NB-092: ``status``,
    ``environment``, ``mainObject``, ``tags``, ``mitre`` as listed, ``droppedFiles``,
    ``network``, ``iocs``; ``None`` where the report has none)."""

    source_id: ConnectorId
    file_id: EntityId
    task_id: ExternalId
    verdict: SampleVerdict | None = None
    score: int | None = Field(default=None, ge=0, le=100)
    threat_name: str | None = Field(default=None, max_length=200)
    techniques: list[Technique] = Field(default_factory=list, max_length=MAX_TECHNIQUES)
    contacted_ids: list[EntityId] = Field(
        default_factory=list, max_length=MAX_LIST, description="IPs and domains it contacted."
    )
    report_ref: str | None = Field(default=None, max_length=200)
    completed_at: AwareDatetime | None = None
    status: str | None = Field(default=None, max_length=20)
    environment: str | None = Field(default=None, max_length=50)
    main_object: SandboxObject | None = None
    tags: list[SandboxText] | None = Field(default=None, max_length=50)
    mitre: list[SandboxTechnique] | None = Field(default=None, max_length=MAX_LIST)
    dropped_files: list[DroppedFile] | None = Field(default=None, max_length=MAX_LIST)
    network: SandboxNetwork | None = None
    iocs: list[SandboxIoc] | None = Field(default=None, max_length=MAX_LIST)

    @model_validator(mode="after")
    def _kinds(self) -> "SampleVerdictRecord":
        _kind(self.file_id, frozenset({EntityKind.FILE}), "file_id")
        for contacted in self.contacted_ids:
            _kind(contacted, frozenset({EntityKind.IP, EntityKind.DOMAIN}), "a contacted entity")
        return self


class ServiceRecord(ContractModel):
    """A service of the inventory: Silver of the CMDB and Gold ``ticketing.services``.
    Fields from ``vibesoar_worker.inventory.models.ServiceRecord`` (``id``, ``name``,
    ``description``, ``criticality``, ``data_classification``, ``owner_id``,
    ``owner_name``, ``business_unit``)."""

    source_id: ConnectorId
    service_id: ServiceId
    entity_id: EntityId
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    criticality: ServiceCriticality
    data_classification: Classification
    owner_id: UserId
    owner_name: str = Field(min_length=1, max_length=200)
    business_unit: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def _entity(self) -> "ServiceRecord":
        if self.entity_id != f"service:{self.service_id.lower()}":
            msg = "the entity id is service:<service id in lower case>"
            raise ValueError(msg)
        return self


class VulnerabilitySeverity(StrEnum):
    """``vibesoar_worker.enrichment.sections.SEVERITIES``."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


Cve = Annotated[str, StringConstraints(pattern=r"^CVE-[0-9]{4}-[0-9]{4,7}$")]


class VulnerabilityRecord(ContractModel):
    """A vulnerability on a device: Silver of Tenable and Gold ``ticketing.vulnerabilities``.
    Fields from the ``asset_vulnerabilities`` query kind (``vibesoar_connector_sdk.kinds.
    vuln.Finding``: ``severity``, ``exploitAvailable``, ``cve``; the mock's ``pluginId``,
    ``pluginName``, ``entityId``, ``applicationId``, ``installedVersion``,
    ``fixedVersion``, ``cvssV3BaseScore``, ``vpr``, ``state``, ``firstFound``,
    ``lastFound``, ``path``, ``cisaKnownExploited``: what the vulnerabilities section shows
    and the priority reads, NB-092)."""

    source_id: ConnectorId
    device_id: EntityId
    vulnerability_id: EntityId
    application_id: EntityId | None = None
    plugin_id: int = Field(ge=1)
    name: str = Field(min_length=1, max_length=300)
    cves: list[Cve] = Field(default_factory=list, max_length=50)
    severity: VulnerabilitySeverity
    cvss_v3: float | None = Field(default=None, ge=0, le=10)
    vpr: float | None = Field(default=None, ge=0, le=10)
    exploit_available: bool | None = None
    installed_version: str | None = Field(default=None, max_length=100)
    fixed_version: str | None = Field(default=None, max_length=100)
    state: str | None = Field(default=None, max_length=20)
    first_found: AwareDatetime | None = None
    last_found: AwareDatetime | None = None
    path: str | None = Field(
        default=None, max_length=1024, description="Where the product found it on the device."
    )
    cisa_known_exploited: bool | None = Field(
        default=None, description="On CISA's Known Exploited Vulnerabilities list."
    )

    @model_validator(mode="after")
    def _kinds(self) -> "VulnerabilityRecord":
        _kind(self.device_id, frozenset({EntityKind.DEVICE}), "device_id")
        _kind(self.vulnerability_id, frozenset({EntityKind.VULNERABILITY}), "vulnerability_id")
        _kind(self.application_id, frozenset({EntityKind.APPLICATION}), "application_id")
        if self.first_found and self.last_found and self.last_found < self.first_found:
            msg = "last_found is not before first_found"
            raise ValueError(msg)
        return self


MAX_RISK_RULES: Final = 50
MAX_RISK_SCORE: Final = 1000
"""An external product's own score scale: Exabeam's alert scores are integers (the
reference's examples stay below 100); the record keeps the product's number unchanged."""
RiskText = Annotated[str, StringConstraints(max_length=1024, pattern=r"^[^\x00-\x1f\x7f<>]*$")]
"""A product's text about a rule (its name, its reason): no control characters, no angle
brackets; shown as plain text, never as markup."""


class RiskRule(ContractModel):
    """One rule behind an external UEBA product's alert score: Exabeam's ``RuleDto``
    (``ruleId``, ``ruleName``, ``ruleReason``, ``riskScore``, ``approxLogTime``), FT-021."""

    rule_id: ExternalId
    name: RiskText = Field(min_length=1)
    reason: RiskText | None = None
    risk_score: int = Field(ge=0, le=MAX_RISK_SCORE)
    observed_at: AwareDatetime | None = None


class RiskAlertRecord(ContractModel):
    """``silver.ueba_risk_alerts`` (and Gold ``ueba.external_risk``): an alert of an external
    UEBA product about one user, with the product's own risk score and the rules behind it
    (FT-021). From Exabeam's Threat Center ``AlertDto``: ``alertId``, the user it is grouped
    by (``groupedbyKey`` ``User``, ``groupedbyValue``), ``riskScore``, ``priority``,
    ``alertName``, ``creationTimestamp``, ``useCases``, the MITRE techniques (``mitres``) and
    ``rules``. The score is the product's, never a KNOTS judgement: a second, named score
    next to KNOTS Simple UEBA's, never blended with it."""

    source_id: ConnectorId
    alert_id: ExternalId
    user_id: EntityId
    risk_score: int = Field(ge=0, le=MAX_RISK_SCORE)
    priority: str | None = Field(default=None, pattern=r"^[A-Z_]{1,32}$")
    alert_name: RiskText = Field(min_length=1, max_length=300)
    created_at: AwareDatetime
    use_cases: list[RiskText] = Field(default_factory=list, max_length=MAX_LIST)
    techniques: list[Technique] = Field(default_factory=list, max_length=MAX_TECHNIQUES)
    rules: list[RiskRule] = Field(default_factory=list, max_length=MAX_RISK_RULES)

    @model_validator(mode="after")
    def _shape(self) -> "RiskAlertRecord":
        _kind(self.user_id, frozenset({EntityKind.USER}), "user_id")
        _unique(self.techniques, "techniques")
        return self


def _silver(
    name: str,
    record: type[ContractModel],
    key: tuple[str, ...],
    kinds: frozenset[EntityKind],
    description: str,
    sources: tuple[str, ...],
    **overrides: FieldClassification,
) -> RecordDataset:
    return RecordDataset(
        name=name,
        layer=RecordLayer.SILVER,
        record=record,
        key=key,
        classifications=classified(record, **overrides),
        entity_kinds=frozenset(k.value for k in kinds),
        description=description,
        sources=sources,
    )


ALL_KINDS: Final = frozenset(EntityKind)

SIGNALS: Final = _silver(
    "signals",
    SilverSignal,
    ("externalId",),
    ALL_KINDS,
    "One signal per Bronze item: today's SignalRecord.",
    ("vibesoar_worker.signals.normalisers.base.SignalRecord",),
    title=CONFIDENTIAL,
    entityRefs=CONFIDENTIAL,
)
ENTITY_OBSERVATIONS: Final = _silver(
    "entity_observations",
    EntityObservation,
    ("id",),
    ALL_KINDS,
    "Entities a source saw, resolved once by KNOTS code into the entity graph.",
    ("knots.emit_entity", "vibesoar_contracts.entities.Entity"),
    displayName=CONFIDENTIAL,
    attributes=CONFIDENTIAL,
)
INVENTORY_OBSERVATIONS: Final = _silver(
    "inventory",
    InventoryObservation,
    ("sourceId", "entityId"),
    ALL_KINDS,
    "The inventory items of a source, as fetch_inventory() returns them today.",
    ("vibesoar_connector_sdk.InventoryItem",),
    displayName=CONFIDENTIAL,
    attributes=CONFIDENTIAL,
)
EVENTS: Final = _silver(
    "events",
    SilverEvent,
    ("sourceId", "eventId"),
    ALL_KINDS,
    "Events of a source that rules and Gold notebooks read.",
    ("vibesoar_worker.detection.simple.context_of",),
    entityRefs=CONFIDENTIAL,
    payload=FieldClassification(classification=Classification.CID),
)

GENERIC_DATASETS: Final = (SIGNALS, ENTITY_OBSERVATIONS, INVENTORY_OBSERVATIONS, EVENTS)
"""The records every Silver notebook may emit, whatever its source."""

ENDPOINT_DEVICES: Final = _silver(
    "endpoint_devices",
    DeviceRecord,
    ("sourceId", "deviceId"),
    frozenset({EntityKind.DEVICE, EntityKind.IP, EntityKind.USER}),
    "Managed devices with their isolation state and logged-on users.",
    ("enrichment.sections.fetch_endpoint", "ueba.collect.Collector._malware"),
    displayName=CONFIDENTIAL,
    loggedOnUserIds=CONFIDENTIAL,
)
ENDPOINT_ALERTS: Final = _silver(
    "endpoint_alerts",
    EndpointAlertRecord,
    ("sourceId", "externalId"),
    ALL_KINDS,
    "Alerts of the endpoint product, as the detection poll keeps them.",
    ("detection.normalize.normalize_defender", "detection.models.Alert"),
    title=CONFIDENTIAL,
    entityIds=CONFIDENTIAL,
)
ENDPOINT_THREATS: Final = _silver(
    "endpoint_threats",
    EndpointThreatRecord,
    ("sourceId", "externalId"),
    frozenset(),
    "The threat and the machine of each endpoint alert, as UEBA's own-device check reads them.",
    ("ueba.collect.Collector._malware", "ueba.payloads.DefenderAlert"),
    threatFamilyName=CONFIDENTIAL,
)
ENDPOINT_MACHINES: Final = _silver(
    "endpoint_machines",
    MachineLogonRecord,
    ("sourceId", "machineId"),
    frozenset({EntityKind.DEVICE}),
    "Machines with their DNS name and logged-on accounts, as UEBA's own-device check reads them.",
    ("ueba.collect.Collector._malware", "ueba.payloads.DefenderMachine"),
    loggedOnUsers=CONFIDENTIAL,
)
INTEL_INDICATORS: Final = _silver(
    "intel_indicators",
    IndicatorRecord,
    ("sourceId", "entityId"),
    frozenset({EntityKind.IP, EntityKind.DOMAIN, EntityKind.FILE}),
    "Indicators of compromise with their reputation.",
    ("query kind intel.indicator", "query kind endpoint.indicators"),
    value=CONFIDENTIAL,
)
_CTI_CONFIDENTIAL: Final = {"name": CONFIDENTIAL, "producerName": CONFIDENTIAL}
"""``name`` is also ``_silver``'s own parameter, so the CTI datasets pass it this way."""
CTI_INDICATORS: Final = RecordDataset(
    name="cti_indicators",
    layer=RecordLayer.SILVER,
    record=CtiIndicatorRecord,
    key=("instanceId", "stixId", "version"),
    classifications=classified(
        CtiIndicatorRecord, **_CTI_CONFIDENTIAL, pattern=CONFIDENTIAL, values=CONFIDENTIAL
    ),
    entity_kinds=frozenset(k.value for k in (EntityKind.IP, EntityKind.DOMAIN, EntityKind.FILE)),
    description="STIX 2.1 indicators of TAXII collections, one row per version, matchable or "
    "with the reason why not.",
    sources=("query kind cti.objects", "ADR 0030 CT2"),
)
CTI_REPORTS: Final = RecordDataset(
    name="cti_reports",
    layer=RecordLayer.SILVER,
    record=CtiReportRecord,
    key=("instanceId", "stixId", "version"),
    classifications=classified(
        CtiReportRecord, **_CTI_CONFIDENTIAL, description=CONFIDENTIAL, software=CONFIDENTIAL
    ),
    entity_kinds=frozenset(),
    description="STIX 2.1 reports of TAXII collections, one row per version: advisory candidates.",
    sources=("query kind cti.objects", "ADR 0030 CT5"),
)
CTI_DATASETS: Final = (CTI_INDICATORS, CTI_REPORTS)
"""The Silver datasets of the ``taxii-cti`` source (AN-030), emitted by
``capabilities/detection/silver/silver-taxii-cti.ipynb`` and registered in
:data:`SOURCE_DATASETS` with the source's notebooks (AN-032): ``taxii-cti`` is a home
source of Detection's Gold contract."""

DIRECTORY_ACCOUNTS: Final = _silver(
    "directory_accounts",
    AccountRecord,
    ("sourceId", "userId"),
    frozenset({EntityKind.USER}),
    "Directory accounts with department, office and state.",
    ("ueba.collect.Collector._directory", "enrichment.sections._ACCOUNT_FIELDS"),
    displayName=CONFIDENTIAL,
    userPrincipalName=CONFIDENTIAL,
    title=CONFIDENTIAL,
)
CLOUD_ACCOUNTS: Final = _silver(
    "cloud_accounts",
    AccountRecord,
    ("sourceId", "userId"),
    frozenset({EntityKind.USER}),
    "Cloud identities with their risk level.",
    ("ueba.collect.Collector._sign_in_accounts", "query kind entra.user"),
    displayName=CONFIDENTIAL,
    userPrincipalName=CONFIDENTIAL,
    title=CONFIDENTIAL,
    riskLevel=CONFIDENTIAL,
    riskState=CONFIDENTIAL,
)
CLOUD_SIGN_INS: Final = _silver(
    "cloud_sign_ins",
    SignInRecord,
    ("sourceId", "signInId"),
    frozenset({EntityKind.USER, EntityKind.IP}),
    "Sign-ins with their location, outcome and risk.",
    ("ueba.collect.Collector._sign_ins", "query kind entra.sign_ins"),
    city=CONFIDENTIAL,
    ipId=CONFIDENTIAL,
    riskLevel=CONFIDENTIAL,
)
VDI_SESSIONS: Final = _silver(
    "vdi_sessions",
    SessionRecord,
    ("sourceId", "sessionId"),
    frozenset({EntityKind.USER, EntityKind.DEVICE, EntityKind.IP}),
    "Virtual desktop sessions of users.",
    ("query kind citrix.sessions",),
    clientDeviceId=CONFIDENTIAL,
    clientIpId=CONFIDENTIAL,
)
FIREWALL_POLICIES: Final = _silver(
    "firewall_policies",
    FirewallRuleRecord,
    ("sourceId", "ruleId"),
    frozenset({EntityKind.FIREWALL_RULE, EntityKind.ZONE, EntityKind.DEVICE}),
    "Firewall rules with their provenance link.",
    ("vibesoar_api.firewall.gateway.InventoryPolicy",),
    reason=CONFIDENTIAL,
    comments=CONFIDENTIAL,
)
INVENTORY_READS: Final = _silver(
    "inventory_reads",
    InventoryReadRecord,
    ("sourceId",),
    frozenset(),
    "The latest inventory read of a source and how many items it held, also none.",
    ("vibesoar_connector_sdk.Connector.fetch_inventory",),
)
NAC_OBSERVATIONS: Final = _silver(
    "nac_observations",
    NacHostRecord,
    ("sourceId", "deviceId"),
    frozenset({EntityKind.DEVICE, EntityKind.IP, EntityKind.ZONE}),
    "Where hosts are connected and whether they are quarantined.",
    ("query kind nac.host",),
)
SANDBOX_ANALYSES: Final = _silver(
    "sandbox_analyses",
    SampleVerdictRecord,
    ("sourceId", "fileId"),
    frozenset({EntityKind.FILE, EntityKind.IP, EntityKind.DOMAIN}),
    "Sandbox analyses of files.",
    ("query kind sandbox.analysis",),
    mainObject=CONFIDENTIAL,
    droppedFiles=CONFIDENTIAL,
)
CMDB_SERVICES: Final = _silver(
    "cmdb_services",
    ServiceRecord,
    ("sourceId", "serviceId"),
    frozenset({EntityKind.SERVICE}),
    "Services with owner and criticality.",
    ("vibesoar_worker.inventory.models.ServiceRecord",),
    ownerName=CONFIDENTIAL,
)
VULNERABILITY_FINDINGS: Final = _silver(
    "vulnerability_findings",
    VulnerabilityRecord,
    ("sourceId", "deviceId", "vulnerabilityId"),
    frozenset({EntityKind.DEVICE, EntityKind.VULNERABILITY, EntityKind.APPLICATION}),
    "Vulnerabilities found on devices.",
    ("query kind vuln.asset_vulnerabilities",),
)

UEBA_RISK_ALERTS: Final = _silver(
    "ueba_risk_alerts",
    RiskAlertRecord,
    ("sourceId", "alertId"),
    frozenset({EntityKind.USER}),
    "An external UEBA product's alerts about users, with its own risk score and rules.",
    ("vibesoar_worker.ueba.external", "Exabeam Threat Center AlertDto"),
    alertName=CONFIDENTIAL,
    rules=CONFIDENTIAL,
)

SOURCE_DATASETS: Final[dict[str, tuple[RecordDataset, ...]]] = {
    "defender-endpoint": (ENDPOINT_ALERTS, ENDPOINT_DEVICES, ENDPOINT_THREATS, ENDPOINT_MACHINES),
    "threat-intel": (INTEL_INDICATORS,),
    "active-directory": (DIRECTORY_ACCOUNTS,),
    "entra-id": (CLOUD_ACCOUNTS, CLOUD_SIGN_INS),
    "citrix": (VDI_SESSIONS,),
    "fortigate": (FIREWALL_POLICIES, INVENTORY_READS),
    "fortinac": (NAC_OBSERVATIONS,),
    "anyrun": (SANDBOX_ANALYSES,),
    "servicenow-cmdb": (CMDB_SERVICES,),
    "tenable": (VULNERABILITY_FINDINGS,),
    "exabeam": (UEBA_RISK_ALERTS,),
    "taxii-cti": CTI_DATASETS,
}
"""The datasets of the ten new Silver notebooks (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md``
section 1.3), of ``silver-exabeam`` (FT-021) and of ``silver-taxii-cti`` (AN-032), by source.
The eight moved normalise flows emit the generic records only."""

SILVER_DATASETS: Final[dict[str, RecordDataset]] = {
    d.name: d for d in (*GENERIC_DATASETS, *(d for ds in SOURCE_DATASETS.values() for d in ds))
}
"""Every Silver dataset by name (``silver.<name>`` in a notebook's inputs and outputs)."""


def silver_dataset(name: DatasetName) -> RecordDataset:
    """The Silver dataset ``name``. Raises ``KeyError`` for an unknown name."""
    return SILVER_DATASETS[name]
