"""Endpoint kinds (EDR, today Microsoft Defender for Endpoint): isolate, release, live
response, block an indicator; the device, its alerts, timeline, machine actions and
indicators. Params models moved verbatim from ``vibesoar_connectors_mock.defender_endpoint``.
"""

import ipaddress
import re
from typing import Literal

from pydantic import Field, model_validator

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import EntityId

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class IsolateParams(ActionParams):
    device_ids: list[EntityId] = Field(min_length=1, max_length=100)
    isolation_type: Literal["Full", "Selective"] = "Full"
    comment: str = Field(min_length=1, max_length=1000)

    def targets(self) -> list[str]:
        return list(self.device_ids)


class ReleaseParams(ActionParams):
    device_ids: list[EntityId] = Field(min_length=1, max_length=100)
    comment: str = Field(min_length=1, max_length=1000)

    def targets(self) -> list[str]:
        return list(self.device_ids)


class LiveResponseCommand(ActionParams):
    type: Literal["RunScript", "GetFile"]
    argument: str = Field(min_length=1, max_length=260, pattern=r"^[^\r\n;&|]+$")


class LiveResponseParams(ActionParams):
    device_id: EntityId
    commands: list[LiveResponseCommand] = Field(min_length=1, max_length=10)
    comment: str = Field(min_length=1, max_length=1000)

    def targets(self) -> list[str]:
        return [self.device_id]


IndicatorType = Literal["IpAddress", "DomainName", "FileSha256"]


class BlockIocParams(ActionParams):
    indicator_type: IndicatorType
    value: str = Field(min_length=1, max_length=253)
    title: str = Field(min_length=1, max_length=200)
    expiration_days: int = Field(default=30, ge=1, le=365)

    @model_validator(mode="after")
    def _value_matches_type(self) -> "BlockIocParams":
        ok = True
        if self.indicator_type == "IpAddress":
            try:
                ipaddress.ip_address(self.value)
            except ValueError:
                ok = False
        elif self.indicator_type == "DomainName":
            ok = bool(_DOMAIN_RE.match(self.value))
        else:
            ok = bool(_SHA256_RE.match(self.value))
        if not ok:
            msg = f"value is not a valid {self.indicator_type}"
            raise ValueError(msg)
        return self

    def entity_id(self) -> str:
        prefix = {"IpAddress": "ip", "DomainName": "domain", "FileSha256": "file"}
        return f"{prefix[self.indicator_type]}:{self.value}"

    def targets(self) -> list[str]:
        return [self.entity_id()]


class DeviceQuery(QueryParams):
    device_id: EntityId


class TimelineQuery(QueryParams):
    device_id: EntityId
    limit: int = Field(default=100, ge=1, le=500)


class OptionalDeviceQuery(QueryParams):
    device_id: EntityId | None = None


class NoQuery(QueryParams):
    pass


class LoggedOnUser(ResultItem):
    account_name: str | None = None


class Machine(ResultItem):
    """``device``: enrichment (device section) and JIT (the EDR lookup)."""

    id: str
    os_platform: str | None = None
    isolation_state: str | None = None
    risk_score: str | None = None
    last_ip_address: str | None = None
    logged_on_users: list[LoggedOnUser] = Field(default_factory=list)


class AlertUser(ResultItem):
    user_name: str | None = None


class AlertEvidence(ResultItem):
    entity_type: str | None = None
    account_name: str | None = None
    sha256: str | None = None
    network_message_id: str | None = None
    ip_address: str | None = None


class Alert(ResultItem):
    """``alerts``: enrichment (device section) and UEBA (malware on the user's device)."""

    id: str
    machine_id: str | None = None
    severity: str | None = None
    status: str | None = None
    title: str | None = None
    alert_creation_time: str | None = None
    related_user: AlertUser | None = None
    evidence: list[AlertEvidence] = Field(default_factory=list)


class MachineAction(ResultItem):
    """``machine_actions``: enrichment (device section)."""

    id: str
    type: str | None = None
    status: str | None = None
    machine_id: str | None = None


class TimelineEvent(ResultItem):
    """``device_timeline``: enrichment (device section)."""

    timestamp: str
    action_type: str | None = None


ISOLATE = ActionKind(
    id="endpoint.isolate",
    capability=Capability.DETECTION,
    title="Isolate device",
    params_model=IsolateParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=5,
)
RELEASE_ISOLATION = ActionKind(
    id="endpoint.release_isolation",
    capability=Capability.DETECTION,
    title="Release device from isolation",
    params_model=ReleaseParams,
    risk_floor=RiskClass.MEDIUM,
    blast_radius_ceiling=5,
)
LIVE_RESPONSE = ActionKind(
    id="endpoint.live_response",
    capability=Capability.DETECTION,
    title="Run live response commands",
    params_model=LiveResponseParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=1,
    timeout_ceiling_seconds=120,
)
BLOCK_IOC = ActionKind(
    id="endpoint.block_ioc",
    capability=Capability.DETECTION,
    title="Block indicator",
    params_model=BlockIocParams,
    risk_floor=RiskClass.MEDIUM,
)

DEVICE = QueryKind(
    namespace="endpoint", name="device", params_model=DeviceQuery, result_model=Machine
)
DEVICE_TIMELINE = QueryKind(
    namespace="endpoint",
    name="device_timeline",
    params_model=TimelineQuery,
    result_model=TimelineEvent,
)
ALERTS = QueryKind(
    namespace="endpoint", name="alerts", params_model=OptionalDeviceQuery, result_model=Alert
)
MACHINE_ACTIONS = QueryKind(
    namespace="endpoint",
    name="machine_actions",
    params_model=OptionalDeviceQuery,
    result_model=MachineAction,
)
INDICATORS = QueryKind(namespace="endpoint", name="indicators", params_model=NoQuery)

ACTIONS = (ISOLATE, RELEASE_ISOLATION, LIVE_RESPONSE, BLOCK_IOC)
QUERIES = (DEVICE, DEVICE_TIMELINE, ALERTS, MACHINE_ACTIONS, INDICATORS)
