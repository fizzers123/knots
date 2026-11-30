"""Firewall kinds (today Fortinet FortiGate ``fw-zh-01``): push an address object, update a
policy, block IPs; one policy, the policies matching a flow, the traffic log and the address
objects. Params models moved verbatim from ``vibesoar_connectors_mock.fortigate``, the demo
rules included (``.example`` FQDNs, the ``fw-zh-01`` rule ids).
"""

import ipaddress
from typing import Literal

from pydantic import Field, IPvAnyAddress, model_validator

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass


class PushObjectParams(ActionParams):
    name: str = Field(min_length=2, max_length=79, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    type: Literal["ipmask", "fqdn"]
    value: str = Field(min_length=1, max_length=253)
    address_group: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    comment: str = Field(min_length=1, max_length=255)

    @model_validator(mode="after")
    def _value_matches_type(self) -> "PushObjectParams":
        if self.type == "ipmask":
            try:
                ipaddress.ip_network(self.value, strict=True)
            except ValueError:
                msg = "value must be an IP address or network"
                raise ValueError(msg) from None
        elif not self.value.endswith(".example"):
            msg = "fqdn objects must be .example domains in the demo"
            raise ValueError(msg)
        return self

    def targets(self) -> list[str]:
        """Entity ids have no ``/``: a network is reported by its network address."""
        if self.type == "ipmask":
            return [f"ip:{ipaddress.ip_network(self.value, strict=True).network_address}"]
        return [f"domain:{self.value}"]


class UpdatePolicyParams(ActionParams):
    """Change sources, destinations, services or the status of one policy (VS-023)."""

    policy_id: int = Field(ge=0, le=999_999)
    srcaddr: list[str] | None = Field(default=None, min_length=1, max_length=50)
    dstaddr: list[str] | None = Field(default=None, min_length=1, max_length=50)
    service: list[str] | None = Field(default=None, min_length=1, max_length=50)
    status: Literal["enable", "disable"] | None = None
    comment: str = Field(min_length=1, max_length=255)

    def targets(self) -> list[str]:
        return [f"firewall_rule:fw-zh-01-{self.policy_id}"]


class BlockIpParams(ActionParams):
    ip_addresses: list[IPvAnyAddress] = Field(min_length=1, max_length=100)
    comment: str = Field(min_length=1, max_length=255)

    def targets(self) -> list[str]:
        return [f"ip:{address}" for address in self.ip_addresses]


class RuleQuery(QueryParams):
    rule_id: str = Field(pattern=r"^firewall_rule:fw-zh-01-[0-9]{1,6}$")


class MatchQuery(QueryParams):
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    port: int | None = Field(default=None, ge=1, le=65535)


class TrafficQuery(QueryParams):
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    """FortiOS log filter ``dstip``: who talked to this address (for example a C2)."""
    limit: int = Field(default=100, ge=1, le=500)


class NoQuery(QueryParams):
    pass


class Named(ResultItem):
    name: str


class PolicyProvenance(ResultItem):
    request_ticket_id: str | None = None
    business_owner_id: str | None = None
    technical_owner_group_id: str | None = None
    reason: str | None = None
    created_at: str | None = None


class Policy(ResultItem):
    """``policy`` and ``policies_matching``: the firewall gateway (API) and enrichment
    (network section). ``entityId`` is set by ``policies_matching``."""

    policyid: int
    name: str
    srcintf: list[Named]
    dstintf: list[Named]
    srcaddr: list[Named]
    dstaddr: list[Named]
    service: list[Named]
    action: str
    status: str
    entity_id: str | None = None
    comments: str | None = None
    hit_count: int | None = None
    last_hit: str | None = None
    firewall: str | None = None
    provenance: PolicyProvenance | None = None


class AddressObject(ResultItem):
    """``address_objects``: the firewall gateway (API)."""

    name: str
    type: str
    subnet: str | None = None
    member_of: list[str] = Field(default_factory=list)


class TrafficRow(ResultItem):
    """``traffic_log``: the firewall gateway (API) and enrichment (network section)."""

    date: str
    time: str
    srcip: str
    dstip: str
    dstport: int
    policyid: int
    app: str | None = None
    action: str | None = None


PUSH_OBJECT = ActionKind(
    id="firewall.push_object",
    capability=Capability.FIREWALL_POLICY,
    title="Push firewall address object",
    params_model=PushObjectParams,
    risk_floor=RiskClass.HIGH,
)
UPDATE_POLICY = ActionKind(
    id="firewall.update_policy",
    capability=Capability.FIREWALL_POLICY,
    title="Update firewall policy",
    params_model=UpdatePolicyParams,
    risk_floor=RiskClass.HIGH,
)
BLOCK_IP = ActionKind(
    id="firewall.block_ip",
    capability=Capability.FIREWALL_POLICY,
    title="Block IP addresses",
    params_model=BlockIpParams,
    risk_floor=RiskClass.HIGH,
    blast_radius_ceiling=20,
)

POLICY = QueryKind(namespace="firewall", name="policy", params_model=RuleQuery, result_model=Policy)
POLICIES_MATCHING = QueryKind(
    namespace="firewall", name="policies_matching", params_model=MatchQuery, result_model=Policy
)
TRAFFIC_LOG = QueryKind(
    namespace="firewall", name="traffic_log", params_model=TrafficQuery, result_model=TrafficRow
)
ADDRESS_OBJECTS = QueryKind(
    namespace="firewall", name="address_objects", params_model=NoQuery, result_model=AddressObject
)

ACTIONS = (PUSH_OBJECT, UPDATE_POLICY, BLOCK_IP)
QUERIES = (POLICY, POLICIES_MATCHING, TRAFFIC_LOG, ADDRESS_OBJECTS)
