"""Inventory: services, service instances and the host context (KNOTS D5).

A **service** (``AA-<4 digits>``) is an application with a responsible person and a
criticality. A **service instance** (``AT-<4 digits>``) is one environment of a service:
``DEV``, ``TEST`` or ``PROD``. A **host** (entity kind ``device``) belongs to one service
instance, named in its entity attribute ``serviceInstanceId``. In the entity graph the
edges are ``service_instance -instance_of-> service``, ``device -runs_on->
service_instance`` and ``service -owned_by-> user``.
"""

from enum import StrEnum

from pydantic import AwareDatetime, Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Classification, ContextStatus, EntityKind
from vibesoar_contracts.ids import (
    ConnectorId,
    EntityId,
    ServiceId,
    ServiceInstanceId,
    TicketId,
    UserId,
    entity_kind_of,
)

HOST_SERVICE_INSTANCE_ATTRIBUTE = "serviceInstanceId"
"""Entity attribute of a host (``device``) that names its service instance."""


class ServiceCriticality(StrEnum):
    """``tier0`` is the most critical (for example payments or e-banking)."""

    TIER0 = "tier0"
    TIER1 = "tier1"
    TIER2 = "tier2"
    TIER3 = "tier3"


class Environment(StrEnum):
    DEV = "DEV"
    TEST = "TEST"
    PROD = "PROD"


def _check_kind(entity_id: str, kind: EntityKind) -> None:
    if entity_kind_of(entity_id) != kind.value:
        msg = f"{entity_id} is not a {kind.value} entity"
        raise ValueError(msg)


class ServiceOwner(ContractModel):
    id: UserId
    display_name: str = Field(min_length=1, max_length=200)


class Service(ContractModel):
    id: ServiceId
    entity_id: EntityId = Field(description="``service:<id in lower case>``.")
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    criticality: ServiceCriticality
    data_classification: Classification
    owner_id: UserId = Field(description="The responsible person (service owner).")
    business_unit: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def _entity(self) -> "Service":
        _check_kind(self.entity_id, EntityKind.SERVICE)
        return self


class ServiceInstance(ContractModel):
    id: ServiceInstanceId
    entity_id: EntityId = Field(description="``service_instance:<id in lower case>``.")
    service_id: ServiceId
    environment: Environment
    name: str = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def _entity(self) -> "ServiceInstance":
        _check_kind(self.entity_id, EntityKind.SERVICE_INSTANCE)
        return self


class ServiceDetail(ContractModel):
    service: Service
    owner: ServiceOwner
    instances: list[ServiceInstance] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _consistent(self) -> "ServiceDetail":
        if self.owner.id != self.service.owner_id:
            msg = "owner must be the service owner"
            raise ValueError(msg)
        if any(i.service_id != self.service.id for i in self.instances):
            msg = "every instance must belong to the service"
            raise ValueError(msg)
        return self


class ServiceQuery(ContractModel):
    q: str | None = Field(default=None, min_length=2, max_length=200)
    criticality: list[ServiceCriticality] = Field(default_factory=list, max_length=4)
    owner_id: UserId | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class HostContext(ContractModel):
    """Host, then instance and environment, then service and its responsible person.

    When the inventory is unreachable only this answer is degraded (NFR-12): ``status``
    is ``degraded`` or ``unavailable`` and the inventory parts are absent.
    """

    host_entity_id: EntityId
    host_name: str = Field(min_length=1, max_length=300)
    status: ContextStatus
    source: ConnectorId | None = None
    fetched_at: AwareDatetime | None = None
    message: str | None = Field(default=None, max_length=500)
    service_instance: ServiceInstance | None = None
    service: Service | None = None
    owner: ServiceOwner | None = None

    @model_validator(mode="after")
    def _consistent(self) -> "HostContext":
        _check_kind(self.host_entity_id, EntityKind.DEVICE)
        if (
            self.service_instance is not None
            and self.service is not None
            and self.service_instance.service_id != self.service.id
        ):
            msg = "the instance must belong to the service"
            raise ValueError(msg)
        if self.owner is not None and (
            self.service is None or self.owner.id != self.service.owner_id
        ):
            msg = "owner must be the service owner"
            raise ValueError(msg)
        return self


class TicketServices(ContractModel):
    """Affected hosts of a ticket with their service context, plus its affected services."""

    ticket_id: TicketId
    status: ContextStatus
    hosts: list[HostContext] = Field(default_factory=list, max_length=200)
    services: list[Service] = Field(default_factory=list, max_length=50)
