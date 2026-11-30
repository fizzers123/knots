"""HTTP route of the topology page (GP-011). Path, operation id and model come from the
contract."""

from typing import Annotated

from fastapi import APIRouter, Depends

from vibesoar_api.actions_api.runtime import get_registry
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_api.topology import probe, service
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.topology import Topology

router = APIRouter(prefix=API_PREFIX)

RegistryDep = Annotated[ConnectorRegistry, Depends(get_registry)]


@contract_route(router, "getTopology")
async def get_topology(
    session: SessionDep, principal: PrincipalDep, registry: RegistryDep, now: NowDep
) -> Topology:
    service.require_reader(principal)
    await probe.refresh(registry)
    return await service.topology(session, principal, registry, now)
