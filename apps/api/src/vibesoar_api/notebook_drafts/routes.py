"""HTTP routes of the draft workspaces. Paths, operation ids and models come from the
contract (``vibesoar_contracts.routes``, tag ``notebook-drafts``).

The service commits a mutation before the answer (BD-015) and puts git back if the commit
fails (FT-002), so the routes do not commit themselves. A draft is of the whole capability
folder: the notebook stem in the path does not narrow the list."""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Request
from knots.repository import LocalGitRepository

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
    get_content_repository,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.notebook_drafts import service
from vibesoar_api.notebook_drafts.editor_access import get_editor_access
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import NotebookStem
from vibesoar_contracts.notebooks import NotebookDraft, NotebookDraftDiscard, NotebookDraftSubmit
from vibesoar_contracts.routes import API_PREFIX

router = APIRouter(prefix=API_PREFIX)
contract_route(router, "getEditorAccess")(get_editor_access)

MUTATE = "notebook_draft_mutate"
STATE_KEY = "notebook_draft_rate_limiter"


def _limiter(settings: NotebookDraftSettings) -> RateLimiter:
    return RateLimiter(limits={MUTATE: settings.mutations_per_minute})


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter(NotebookDraftSettings()))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(NotebookDraftSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


def get_drafts(
    repository: Annotated[LocalGitRepository, Depends(get_content_repository)],
    settings: Annotated[NotebookDraftSettings, Depends(get_draft_settings)],
    flows: Annotated[FlowApiSettings, Depends(get_flow_settings)],
    content: Annotated[ConnectorContentSettings, Depends(get_connector_settings)],
) -> service.DraftsConfig:
    return service.DraftsConfig(repository, settings, flows, content)


DraftsDep = Annotated[service.DraftsConfig, Depends(get_drafts)]
LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
CapabilityPath = Annotated[Capability, Path(alias="capabilityId")]
StemPath = Annotated[NotebookStem, Path(alias="notebookStem")]


@contract_route(router, "listNotebookDrafts")
async def list_notebook_drafts(
    capability: CapabilityPath,
    stem: StemPath,
    session: SessionDep,
    principal: PrincipalDep,
    drafts: DraftsDep,
) -> list[NotebookDraft]:
    del stem
    return await service.list_drafts(session, principal, drafts, capability)


@contract_route(router, "openNotebookDraft")
async def open_notebook_draft(
    capability: CapabilityPath,
    stem: StemPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    drafts: DraftsDep,
    limiter: LimiterDep,
) -> NotebookDraft:
    limiter.check(principal.user_id, MUTATE)
    return await service.open_draft(session, principal, drafts, capability, stem, now)


@contract_route(router, "submitNotebookDraft")
async def submit_notebook_draft(
    capability: CapabilityPath,
    stem: StemPath,
    body: NotebookDraftSubmit,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    drafts: DraftsDep,
    limiter: LimiterDep,
) -> NotebookDraft:
    limiter.check(principal.user_id, MUTATE)
    return await service.submit_draft(session, principal, drafts, capability, stem, body, now)


@contract_route(router, "discardNotebookDraft")
async def discard_notebook_draft(
    capability: CapabilityPath,
    stem: StemPath,
    body: NotebookDraftDiscard,
    session: SessionDep,
    principal: PrincipalDep,
    drafts: DraftsDep,
    limiter: LimiterDep,
) -> NotebookDraft:
    limiter.check(principal.user_id, MUTATE)
    return await service.discard_draft(session, principal, drafts, capability, stem, body)
