"""``POST /config/{domain}/proposals`` (contract ``proposeConfigChange``, tag ``config``).

A proposal commits before it answers, as ``stopSource`` does (BD-011, FT-002): the
session's own commit runs after the response, and the next request must find it."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Request
from knots.repository import LocalGitRepository

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.config.settings import (
    ConfigApiSettings,
    get_config_settings,
    get_content_repository,
)
from vibesoar_api.config_editor import service
from vibesoar_api.config_editor.settings import EditorSettings
from vibesoar_api.config_editor.writer import EditorOn, get_editor
from vibesoar_api.config_editor.writer import install as install_writer
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.config import ConfigDomainId, ConfigProposal, ConfigProposalResult
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)

PROPOSE = "config_propose"
LIMITER_KEY = "config_editor_rate_limiter"


def _limiter(settings: EditorSettings) -> RateLimiter:
    return RateLimiter(limits={PROPOSE: settings.proposals_per_minute})


def install(app: FastAPI) -> None:
    settings = EditorSettings()
    setattr(app.state, LIMITER_KEY, _limiter(settings))
    install_writer(app, settings)


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, LIMITER_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(EditorSettings())
        setattr(request.app.state, LIMITER_KEY, limiter)
    return limiter


@contract_route(router, "proposeConfigChange")
async def propose_config_change(
    editor: Annotated[EditorOn, Depends(get_editor)],
    domain: Annotated[ConfigDomainId, Path(alias="domain")],
    body: ConfigProposal,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    flows: Annotated[FlowApiSettings, Depends(get_flow_settings)],
    settings: Annotated[ConfigApiSettings, Depends(get_config_settings)],
    repository: Annotated[LocalGitRepository, Depends(get_content_repository)],
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> ConfigProposalResult:
    limiter.check(principal.user_id, PROPOSE)
    result = await service.propose(
        session,
        principal,
        editor.make_writer(flows),
        repository,
        flows,
        settings,
        domain,
        body,
        now,
    )
    await session.commit()
    return result
