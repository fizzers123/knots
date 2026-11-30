"""CMDB records at the connector boundary, validated with Pydantic, and the normalised snapshot.

The CMDB speaks ServiceNow: ``number``, ``busines_criticality`` (its historic spelling),
``owned_by`` as a user reference, ``environment`` as ``Production``/``Test``/
``Development``. A record that does not validate is rejected and counted, never stored,
and its content is never logged. Unknown fields are ignored, because a real CMDB sends
many more.
"""

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, field_validator

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.ids import ServiceId, ServiceInstanceId, UserId
from vibesoar_contracts.inventory import Environment, ServiceCriticality

CONNECTOR_ID = "servicenow-cmdb"

CRITICALITY: dict[str, ServiceCriticality] = {
    "1 - most critical": ServiceCriticality.TIER0,
    "2 - somewhat critical": ServiceCriticality.TIER1,
    "3 - less critical": ServiceCriticality.TIER2,
    "4 - not critical": ServiceCriticality.TIER3,
}
CLASSIFICATION: dict[str, Classification] = {
    "internal": Classification.INTERNAL,
    "confidential": Classification.CONFIDENTIAL,
    "strictly confidential (cid)": Classification.CID,
}
ENVIRONMENT: dict[str, Environment] = {
    "production": Environment.PROD,
    "test": Environment.TEST,
    "development": Environment.DEV,
}


def _choice[T](table: Mapping[str, T]) -> BeforeValidator:
    """Map a ServiceNow choice label (case-insensitive) to the KNOTS value."""

    def parse(value: object) -> object:
        if isinstance(value, str) and value.strip().lower() in table:
            return table[value.strip().lower()]
        return value

    return BeforeValidator(parse)


class CmdbRecord(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, str_strip_whitespace=True)


class CmdbUserRef(CmdbRecord):
    user_name: UserId
    name: str = Field(min_length=1, max_length=200)


class CmdbService(CmdbRecord):
    number: ServiceId
    name: str = Field(min_length=1, max_length=200)
    short_description: str = Field(default="", max_length=2000)
    busines_criticality: Annotated[ServiceCriticality, _choice(CRITICALITY)]
    u_data_classification: Annotated[Classification, _choice(CLASSIFICATION)]
    owned_by: CmdbUserRef
    u_business_unit: str = Field(min_length=1, max_length=100)


class CmdbInstance(CmdbRecord):
    number: ServiceInstanceId
    name: str = Field(min_length=1, max_length=200)
    service: ServiceId
    environment: Annotated[Environment, _choice(ENVIRONMENT)]


HOSTNAME = r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$"
FQDN = r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$"


class CmdbHost(CmdbRecord):
    name: str = Field(pattern=HOSTNAME)
    fqdn: str | None = Field(default=None, pattern=FQDN)
    ip_address: str | None = Field(default=None, max_length=45)
    os: str | None = Field(default=None, max_length=200)
    location: str | None = Field(default=None, max_length=100)
    company: str | None = Field(default=None, max_length=200)
    sys_class_name: str | None = Field(default=None, max_length=80)
    u_service_instance: ServiceInstanceId

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        return str(ipaddress.ip_address(value))

    @property
    def entity_id(self) -> str:
        return f"device:{self.name.lower()}"


@dataclass(frozen=True)
class ServiceRecord:
    id: str
    name: str
    description: str
    criticality: ServiceCriticality
    data_classification: Classification
    owner_id: str
    owner_name: str
    business_unit: str

    @property
    def entity_id(self) -> str:
        return f"service:{self.id.lower()}"


@dataclass(frozen=True)
class InstanceRecord:
    id: str
    service_id: str
    environment: Environment
    name: str

    @property
    def entity_id(self) -> str:
        return f"service_instance:{self.id.lower()}"


@dataclass(frozen=True)
class HostRecord:
    name: str
    instance_id: str
    fqdn: str | None
    ip_address: str | None
    os: str | None
    location: str | None
    company: str | None
    host_class: str | None

    @property
    def entity_id(self) -> str:
        return f"device:{self.name.lower()}"


@dataclass(frozen=True)
class Snapshot:
    services: dict[str, ServiceRecord] = field(default_factory=dict)
    instances: dict[str, InstanceRecord] = field(default_factory=dict)
    hosts: dict[str, HostRecord] = field(default_factory=dict)
    """By entity id."""
    rejected: int = 0
    """Records that did not validate, were duplicates or name an unknown parent."""


def _valid[M: CmdbRecord](model: type[M], items: Iterable[Mapping[str, JsonValue]]) -> list[M]:
    return [m for m in (_one(model, item) for item in items) if m is not None]


def _one[M: CmdbRecord](model: type[M], item: Mapping[str, JsonValue]) -> M | None:
    try:
        return model.model_validate(dict(item))
    except ValidationError:
        return None


def normalise(
    services: Sequence[Mapping[str, JsonValue]],
    instances: Sequence[Mapping[str, JsonValue]],
    hosts: Sequence[Mapping[str, JsonValue]],
) -> Snapshot:
    """Validate the three CMDB tables and keep a consistent tree: every instance names a
    known service and every host a known instance. The first of duplicates wins."""
    valid_services = _valid(CmdbService, services)
    valid_instances = _valid(CmdbInstance, instances)
    valid_hosts = _valid(CmdbHost, hosts)
    rejected = (
        len(services)
        - len(valid_services)
        + len(instances)
        - len(valid_instances)
        + len(hosts)
        - len(valid_hosts)
    )

    snapshot = Snapshot()
    for s in valid_services:
        if s.number in snapshot.services:
            rejected += 1
            continue
        snapshot.services[s.number] = ServiceRecord(
            id=s.number,
            name=s.name,
            description=s.short_description,
            criticality=s.busines_criticality,
            data_classification=s.u_data_classification,
            owner_id=s.owned_by.user_name,
            owner_name=s.owned_by.name,
            business_unit=s.u_business_unit,
        )
    for i in valid_instances:
        if i.number in snapshot.instances or i.service not in snapshot.services:
            rejected += 1
            continue
        snapshot.instances[i.number] = InstanceRecord(
            id=i.number, service_id=i.service, environment=i.environment, name=i.name
        )
    for h in valid_hosts:
        if h.entity_id in snapshot.hosts or h.u_service_instance not in snapshot.instances:
            rejected += 1
            continue
        snapshot.hosts[h.entity_id] = HostRecord(
            name=h.name,
            instance_id=h.u_service_instance,
            fqdn=h.fqdn.lower() if h.fqdn else None,
            ip_address=h.ip_address,
            os=h.os,
            location=h.location,
            company=h.company,
            host_class=h.sys_class_name,
        )
    return Snapshot(snapshot.services, snapshot.instances, snapshot.hosts, rejected)
