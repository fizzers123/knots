"""Network access control kinds (today Fortinet FortiNAC): quarantine and release a device;
where a host is connected. Params models moved verbatim from
``vibesoar_connectors_mock.fortinac``.
"""

from pydantic import Field, IPvAnyAddress, model_validator

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.ids import EntityId


class NacDeviceParams(ActionParams):
    device_ids: list[EntityId] = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)

    def targets(self) -> list[str]:
        return list(self.device_ids)


class HostQuery(QueryParams):
    device_id: EntityId | None = None
    ip: IPvAnyAddress | None = None

    @model_validator(mode="after")
    def _one_key(self) -> "HostQuery":
        if (self.device_id is None) == (self.ip is None):
            msg = "give exactly one of deviceId or ip"
            raise ValueError(msg)
        return self


class Host(ResultItem):
    """``host``: enrichment (network access section)."""

    ip_address: str | None = None
    zone_id: str | None = None
    vlan: int | None = None
    quarantined: bool | None = None
    switch: str | None = None
    port: str | None = None
    posture: str | None = None


QUARANTINE = ActionKind(
    id="nac.quarantine",
    capability=Capability.FIREWALL_POLICY,
    title="Move device to the quarantine VLAN",
    params_model=NacDeviceParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=5,
)
RELEASE = ActionKind(
    id="nac.release",
    capability=Capability.FIREWALL_POLICY,
    title="Release device from quarantine",
    params_model=NacDeviceParams,
    risk_floor=RiskClass.MEDIUM,
    blast_radius_ceiling=5,
)

HOST = QueryKind(namespace="nac", name="host", params_model=HostQuery, result_model=Host)

ACTIONS = (QUARANTINE, RELEASE)
QUERIES = (HOST,)
