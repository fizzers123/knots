"""HTTP routes of Platform > Capabilities. Paths, operation ids and models come from the
contract (``vibesoar_contracts.routes``, tag ``capabilities``, ADR 0021 section 8)."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request
from knots.repository import LocalGitRepository
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.capabilities import connection, resolve, service
from vibesoar_api.capabilities.access import require_connection, require_page
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
    get_content_repository,
)
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.notebooks.settings import NotebookSettings, get_notebook_settings
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import ConnectorId
from vibesoar_contracts.notebooks import (
    CapabilityPage,
    CapabilitySummary,
    LegacyMapping,
    LegacyMappingQuery,
    SourceConnection,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

READ = "capabilities_read"
STATE_KEY = "capabilities_rate_limiter"


class CapabilitiesApiSettings(BaseSettings):
    """``VIBESOAR_CAPABILITIES_READS_PER_MINUTE``: reads per person and minute (120)."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CAPABILITIES_", env_file=".env", extra="ignore", frozen=True
    )

    reads_per_minute: int = Field(default=120, ge=1, le=600)


def _limiter(settings: CapabilitiesApiSettings) -> RateLimiter:
    return RateLimiter(limits={READ: settings.reads_per_minute})


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter(CapabilitiesApiSettings()))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(CapabilitiesApiSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
RepositoryDep = Annotated[LocalGitRepository, Depends(get_content_repository)]
NotebookSettingsDep = Annotated[NotebookSettings, Depends(get_notebook_settings)]
ContentDep = Annotated[ConnectorContentSettings, Depends(get_connector_settings)]
CapabilityPath = Annotated[Capability, Path(alias="capabilityId")]
SourcePath = Annotated[ConnectorId, Path(alias="sourceId")]


@contract_route(router, "listCapabilities")
async def list_capabilities(
    session: SessionDep, principal: PrincipalDep, now: NowDep, limiter: LimiterDep
) -> list[CapabilitySummary]:
    reads = require_page(principal)
    limiter.check(principal.user_id, READ)
    return await service.list_capabilities(session, principal, reads, now)


@contract_route(router, "getCapability")
async def get_capability(
    capability: CapabilityPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
    repository: RepositoryDep,
    notebooks: NotebookSettingsDep,
    content: ContentDep,
) -> CapabilityPage:
    reads = require_page(principal)
    limiter.check(principal.user_id, READ)
    owners = service.OwnerSources(repository, notebooks, content.owner_group)
    return await service.get_capability(session, principal, reads, capability, now, owners)


@contract_route(router, "getSourceConnection")
async def get_source_connection(
    capability: CapabilityPath,
    source_id: SourcePath,
    session: SessionDep,
    principal: PrincipalDep,
    limiter: LimiterDep,
) -> SourceConnection:
    require_connection(principal)
    limiter.check(principal.user_id, READ)
    return await connection.get_connection(session, capability, source_id)


@contract_route(router, "resolveLegacyNotebook")
async def resolve_legacy_notebook(
    query: Annotated[LegacyMappingQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    limiter: LimiterDep,
) -> LegacyMapping:
    limiter.check(principal.user_id, READ)
    return await resolve.resolve(session, principal, query)
