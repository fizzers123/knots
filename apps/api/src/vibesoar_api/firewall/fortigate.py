"""FortiGate payloads at the connector boundary (NFR-11) and their translation into rules.

The connector returns product field names (``policyid``, ``srcintf``, ``hitCount``). Every
payload is validated with these models before anything reaches the entity graph; unknown
fields are ignored, missing or malformed ones reject the item.
"""

import ipaddress
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime, time
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress
from pydantic.alias_generators import to_camel

from vibesoar_contracts.firewall import AddressObject, RuleAction, RuleSnapshot

ANY_ZONE = "any"
ALL_SERVICES = "ALL"
SERVICE_PORTS: dict[str, frozenset[int]] = {
    "SMB": frozenset({445}),
    "HTTPS": frozenset({443}),
    "HTTP": frozenset({80}),
    "PROXY": frozenset({8080}),
    "SSH": frozenset({22}),
    "RDP": frozenset({3389}),
    "DNS": frozenset({53}),
}
"""Ports per service name. An unknown service counts as every port (conservative)."""

_SLUG = re.compile(r"[^a-z0-9._-]+")

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Payload(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        extra="ignore",
        frozen=True,
        str_strip_whitespace=True,
    )


class Named(Payload):
    name: str = Field(min_length=1, max_length=79)


class FortiGateProvenance(Payload):
    request_ticket_id: str | None = Field(default=None, max_length=64)
    business_owner_id: str | None = Field(default=None, max_length=64)
    technical_owner_group_id: str | None = Field(default=None, max_length=64)
    reason: str = Field(default="", max_length=2000)
    created_at: AwareDatetime | None = None


class FortiGatePolicy(Payload):
    policyid: int = Field(ge=0, le=999_999)
    name: str = Field(min_length=1, max_length=200)
    srcintf: list[Named] = Field(min_length=1)
    dstintf: list[Named] = Field(min_length=1)
    srcaddr: list[Named] = Field(min_length=1)
    dstaddr: list[Named] = Field(min_length=1)
    service: list[Named] = Field(min_length=1)
    action: RuleAction
    status: Literal["enable", "disable"]
    comments: str = Field(default="", max_length=1023)
    hit_count: int = Field(default=0, ge=0)
    last_hit: AwareDatetime | None = None
    firewall: str = Field(default="", max_length=64)
    provenance: FortiGateProvenance | None = None


class FortiGateAddress(Payload):
    name: str = Field(min_length=1, max_length=79)
    type: str = Field(min_length=1, max_length=32)
    subnet: str | None = Field(default=None, max_length=43)
    member_of: list[str] = Field(default_factory=list)


class FortiGateZone(Payload):
    entity_id: str = Field(pattern=r"^zone:[a-z0-9][a-z0-9._-]{0,120}$")
    display_name: str = Field(min_length=1, max_length=300)
    network: str | None = Field(default=None, max_length=43)


class TrafficRow(Payload):
    date: date
    time: time
    srcip: IPvAnyAddress
    dstip: IPvAnyAddress
    dstport: int = Field(ge=1, le=65535)
    policyid: int = Field(ge=0)

    @property
    def at(self) -> datetime:
        return datetime.combine(self.date, self.time, tzinfo=UTC)


def zone_id(interface: str) -> str | None:
    """``Office-Clients`` -> ``zone:office-clients``; ``any`` matches every zone."""
    if interface.lower() == ANY_ZONE:
        return None
    return "zone:" + _SLUG.sub("-", interface.lower()).strip("-")


def ports_for(services: Iterable[str]) -> list[int] | None:
    """The ports a service list allows, ``None`` for every port."""
    ports: set[int] = set()
    for service in services:
        known = SERVICE_PORTS.get(service)
        if service == ALL_SERVICES or known is None:
            return None
        ports |= known
    return sorted(ports)


def _network(value: str | None) -> Network | None:
    if value is None:
        return None
    try:
        return ipaddress.ip_network(value.replace(" ", "/"), strict=False)
    except ValueError:
        return None


class AddressBook:
    """Address objects and groups by name, resolved to networks."""

    def __init__(self, addresses: Iterable[FortiGateAddress]) -> None:
        self._networks: dict[str, Network] = {}
        self._groups: dict[str, list[str]] = {}
        for address in addresses:
            network = _network(address.subnet) if address.type == "ipmask" else None
            if network is not None:
                self._networks[address.name] = network
            for group in address.member_of:
                self._groups.setdefault(group, []).append(address.name)

    def network(self, name: str) -> Network | None:
        return self._networks.get(name)

    def resolve(self, names: Iterable[str]) -> list[AddressObject]:
        """Objects as named in the policy; a group expands to its member objects. Names
        that do not resolve to an IP network (FQDN objects, unknown names) are left out."""
        resolved: dict[str, AddressObject] = {}
        for name in names:
            members = self._groups.get(name)
            for member in members if members is not None else [name]:
                network = self._networks.get(member)
                if network is not None:
                    resolved[member] = AddressObject(name=member, network=str(network))
        return list(resolved.values())


def snapshot(policy: FortiGatePolicy, book: AddressBook) -> RuleSnapshot:
    services = [s.name for s in policy.service]
    return RuleSnapshot(
        policy_id=policy.policyid,
        name=policy.name,
        source_zone_id=zone_id(policy.srcintf[0].name),
        destination_zone_id=zone_id(policy.dstintf[0].name),
        source_addresses=book.resolve(a.name for a in policy.srcaddr),
        destination_addresses=book.resolve(a.name for a in policy.dstaddr),
        services=services,
        ports=ports_for(services),
        action=policy.action,
        enabled=policy.status == "enable",
    )


def parse_policy(attributes: Mapping[str, object]) -> FortiGatePolicy:
    """Validate one inventory item's attributes. Raises ``pydantic.ValidationError``."""
    return FortiGatePolicy.model_validate(dict(attributes))
