"""HTTP routes of the configuration life cycle. Paths, operation ids and models come from
the contract (``vibesoar_contracts.routes``, tag ``config``)."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.config import activation, service
from vibesoar_api.config.settings import (
    ConfigApiSettings,
    get_config_settings,
    get_content_repository,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.approvals import Approval
from vibesoar_contracts.common import Page
from vibesoar_contracts.config import (
    AccessImpact,
    AccessTestRun,
    AccessTestRunCreate,
    ConfigDeploy,
    ConfigDiff,
    ConfigDiffQuery,
    ConfigDomain,
    ConfigDomainId,
    ConfigMarkDegraded,
    ConfigOwnerApprove,
    ConfigPromote,
    ConfigPromotionGate,
    ConfigRollback,
    ConfigSyncResult,
    ConfigVersion,
    ConfigVersionDetail,
    ConfigVersionQuery,
    ShadowEvaluation,
)
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

SYNC = "config_sync"
MUTATE = "config_mutate"
TEST_RUN = "config_test_run"
STATE_KEY = "config_rate_limiter"


def _limiter(settings: ConfigApiSettings) -> RateLimiter:
    return RateLimiter(
        limits={
            SYNC: settings.sync_per_minute,
            MUTATE: settings.mutations_per_minute,
            TEST_RUN: settings.test_runs_per_minute,
        }
    )


def install(app: FastAPI) -> None:
    settings = ConfigApiSettings()
    setattr(app.state, STATE_KEY, _limiter(settings))
    if settings.baseline_on_start:
        activation.install_baseline(app, lambda: AsyncSession(get_engine(), expire_on_commit=False))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(ConfigApiSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


SettingsDep = Annotated[ConfigApiSettings, Depends(get_config_settings)]
FlowSettingsDep = Annotated[FlowApiSettings, Depends(get_flow_settings)]
RepositoryDep = Annotated[LocalGitRepository, Depends(get_content_repository)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
DomainPath = Annotated[ConfigDomainId, Path(alias="domain")]
VersionPath = Annotated[int, Path(alias="version", ge=1)]


async def commit_before_answer(session: AsyncSession) -> None:
    """Commit before the answer, as ``stopSource`` does: the session's own commit runs
    after the response, and the page's next read must find the change (BD-011, FT-002)."""
    await session.commit()


@contract_route(router, "listConfigDomains")
async def list_config_domains(
    session: SessionDep, principal: PrincipalDep, settings: SettingsDep, now: NowDep
) -> list[ConfigDomain]:
    return await service.list_domains(session, principal, settings, now)


@contract_route(router, "syncConfigVersions")
async def sync_config_versions(
    domain: DomainPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    repository: RepositoryDep,
    flows: FlowSettingsDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> ConfigSyncResult:
    limiter.check(principal.user_id, SYNC)
    result = await service.sync(session, principal, repository, flows, settings, domain, now)
    await commit_before_answer(session)
    return result


@contract_route(router, "listConfigVersions")
async def list_config_versions(
    domain: DomainPath,
    query: Annotated[ConfigVersionQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> Page[ConfigVersion]:
    return await service.list_versions(session, principal, settings, domain, query)


@contract_route(router, "getConfigVersion")
async def get_config_version(
    domain: DomainPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConfigVersionDetail:
    return await service.get_version(session, principal, settings, domain, version, repository)


@contract_route(router, "getConfigVersionDiff")
async def get_config_version_diff(
    domain: DomainPath,
    version: VersionPath,
    query: Annotated[ConfigDiffQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConfigDiff:
    return await service.get_diff(session, principal, settings, domain, version, query, repository)


@contract_route(router, "startConfigAccessTestRun")
async def start_config_access_test_run(
    domain: DomainPath,
    version: VersionPath,
    body: AccessTestRunCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> AccessTestRun:
    limiter.check(principal.user_id, TEST_RUN)
    run = await service.start_test_run(
        session, principal, settings, domain, version, body, repository, now
    )
    await commit_before_answer(session)
    return run


@contract_route(router, "listConfigAccessTestRuns")
async def list_config_access_test_runs(
    domain: DomainPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> list[AccessTestRun]:
    return await service.list_test_runs(session, principal, settings, domain, version)


@contract_route(router, "deployConfigVersionToTest")
async def deploy_config_version_to_test(
    domain: DomainPath,
    version: VersionPath,
    body: ConfigDeploy,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ConfigVersion:
    limiter.check(principal.user_id, MUTATE)
    deployed = await service.deploy(
        session, principal, settings, domain, version, body, repository, now
    )
    await commit_before_answer(session)
    return deployed


@contract_route(router, "listConfigShadowEvaluations")
async def list_config_shadow_evaluations(
    domain: DomainPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> list[ShadowEvaluation]:
    return await service.list_shadow(session, principal, settings, domain, version)


@contract_route(router, "getConfigImpact")
async def get_config_impact(
    domain: DomainPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    settings: SettingsDep,
) -> AccessImpact:
    return await service.get_impact(session, principal, settings, domain, version)


@contract_route(router, "computeConfigImpact")
async def compute_config_impact(
    domain: DomainPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> AccessImpact:
    limiter.check(principal.user_id, MUTATE)
    impact = await service.compute_impact(
        session, principal, settings, domain, version, now, repository
    )
    await commit_before_answer(session)
    return impact


@contract_route(router, "approveConfigVersionOwner")
async def approve_config_version_owner(
    domain: DomainPath,
    version: VersionPath,
    body: ConfigOwnerApprove,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> Approval:
    limiter.check(principal.user_id, MUTATE)
    approval = await service.approve_owner(session, principal, settings, domain, version, body, now)
    await commit_before_answer(session)
    return approval


@contract_route(router, "getConfigPromotionGate")
async def get_config_promotion_gate(
    domain: DomainPath,
    version: VersionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
) -> ConfigPromotionGate:
    return await service.promotion_gate(
        session, principal, settings, domain, version, repository, now
    )


@contract_route(router, "promoteConfigVersionToProd")
async def promote_config_version_to_prod(
    domain: DomainPath,
    version: VersionPath,
    body: ConfigPromote,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ConfigVersion:
    limiter.check(principal.user_id, MUTATE)
    promoted = await service.promote(
        session, principal, settings, domain, version, body, repository, now
    )
    await commit_before_answer(session)
    return promoted


@contract_route(router, "markConfigVersionDegraded")
async def mark_config_version_degraded(
    domain: DomainPath,
    version: VersionPath,
    body: ConfigMarkDegraded,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    limiter: LimiterDep,
) -> ConfigVersion:
    limiter.check(principal.user_id, MUTATE)
    degraded = await service.mark_degraded(session, principal, settings, domain, version, body, now)
    await commit_before_answer(session)
    return degraded


@contract_route(router, "rollbackConfig")
async def rollback_config(
    domain: DomainPath,
    body: ConfigRollback,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    settings: SettingsDep,
    repository: RepositoryDep,
    limiter: LimiterDep,
) -> ConfigDomain:
    limiter.check(principal.user_id, MUTATE)
    rolled_back = await service.rollback(
        session, principal, settings, domain, body, repository, now
    )
    await commit_before_answer(session)
    return rolled_back
