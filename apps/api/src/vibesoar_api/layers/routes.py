"""HTTP routes of Admin → Layers. Paths, operation ids and models come from the contract
(``vibesoar_contracts.routes``, tag ``layers``, ADR 0019 section 10).

Every changing route commits before it answers (BD-011): the session's own commit runs
after the response, and the next request reads what this one wrote. The owner approval
of a report finds the uploaded report, the activation finds the owner approval."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.layers import service
from vibesoar_api.layers.settings import (
    LayersApiSettings,
    get_layers_settings,
    get_report_key,
)
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.layers import (
    BackendActivate,
    BackendDeactivate,
    BackendId,
    BackendOwnerApproval,
    BronzeStats,
    BronzeStatsQuery,
    ConformanceReport,
    ConformanceReportUpload,
    LayerBackend,
    LayerBackendSummary,
    LayerStatus,
)
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_layers.settings import BronzeSettings, load_settings

router = APIRouter(prefix=API_PREFIX)

READ = "layers_read"
MUTATE = "layers_mutate"
STATE_KEY = "layers_rate_limiter"


def _limiter(settings: LayersApiSettings) -> RateLimiter:
    return RateLimiter(
        limits={READ: settings.reads_per_minute, MUTATE: settings.mutations_per_minute}
    )


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter(LayersApiSettings()))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(LayersApiSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


def get_bronze_settings() -> BronzeSettings:
    """FastAPI dependency; tests override it."""
    return load_settings()


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
SettingsDep = Annotated[LayersApiSettings, Depends(get_layers_settings)]
BronzeDep = Annotated[BronzeSettings, Depends(get_bronze_settings)]
KeyDep = Annotated[bytes | None, Depends(get_report_key)]
BackendPath = Annotated[BackendId, Path(alias="backendId")]


@contract_route(router, "getLayers")
async def get_layers(
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    bronze: BronzeDep,
    limiter: LimiterDep,
) -> LayerStatus:
    limiter.check(principal.user_id, READ)
    return await service.status(session, principal, now, bronze)


@contract_route(router, "getBronzeStats")
async def get_bronze_stats(
    query: Annotated[BronzeStatsQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    limiter: LimiterDep,
) -> BronzeStats:
    limiter.check(principal.user_id, READ)
    return await service.bronze_stats(session, principal, query)


@contract_route(router, "listLayerBackends")
async def list_layer_backends(
    session: SessionDep, principal: PrincipalDep, limiter: LimiterDep
) -> list[LayerBackendSummary]:
    limiter.check(principal.user_id, READ)
    return await service.list_backends(session, principal)


@contract_route(router, "getLayerBackend")
async def get_layer_backend(
    backend_id: BackendPath, session: SessionDep, principal: PrincipalDep, limiter: LimiterDep
) -> LayerBackend:
    limiter.check(principal.user_id, READ)
    return await service.backend_detail(session, principal, backend_id)


@contract_route(router, "uploadConformanceReport")
async def upload_conformance_report(
    backend_id: BackendPath,
    body: ConformanceReportUpload,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    key: KeyDep,
    limiter: LimiterDep,
) -> ConformanceReport:
    limiter.check(principal.user_id, MUTATE)
    report = await service.upload_report(session, principal, backend_id, body, key, now)
    await session.commit()
    return report


@contract_route(router, "approveLayerBackendOwner")
async def approve_layer_backend_owner(
    backend_id: BackendPath,
    body: BackendOwnerApproval,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> Approval:
    limiter.check(principal.user_id, MUTATE)
    approval = await service.approve_owner(session, principal, settings, backend_id, body, now)
    await session.commit()
    return approval


@contract_route(router, "activateLayerBackend")
async def activate_layer_backend(
    backend_id: BackendPath,
    body: BackendActivate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> LayerBackend:
    limiter.check(principal.user_id, MUTATE)
    backend = await service.activate(session, principal, settings, backend_id, body, now)
    await session.commit()
    return backend


@contract_route(router, "deactivateLayerBackend")
async def deactivate_layer_backend(
    backend_id: BackendPath,
    body: BackendDeactivate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> LayerBackend:
    limiter.check(principal.user_id, MUTATE)
    backend = await service.deactivate(session, principal, backend_id, body, now)
    await session.commit()
    return backend
