"""HTTP routes of the SOC's suppressions (tag ``suppressions``, ADR 0025 S8). Paths,
operation ids and models come from the contract.

Rate limits (NFR-11): every change shares the per-user mutating limit, the preview has its
own (it scans 30 days of signals), reads a generous one. The evidence report and the
context are registered before ``/suppressions/{suppressionId}`` so their paths are never
read as an id.

Every route that changes something commits before it answers (AN-064): the request's
session commits only after the response is sent (``kernel/db.py``), so the next read on
another connection, the approver's right after a creation, could find no row yet and
answer 404. The preview and the reads change nothing and leave it to the session.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Path, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.ratelimit import RateLimiter
from vibesoar_api.config.settings import ConfigApiSettings, get_config_settings
from vibesoar_api.kernel.routes import contract_route
from vibesoar_api.suppressions import lifecycle, reads, service
from vibesoar_api.suppressions import preview as previews
from vibesoar_api.suppressions.settings import SuppressionApiSettings, get_suppression_settings
from vibesoar_api.tickets.deps import NowDep, PrincipalDep, SessionDep
from vibesoar_contracts.common import Page
from vibesoar_contracts.ids import SuppressionId
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.suppressions import (
    Suppression,
    SuppressionContext,
    SuppressionContextQuery,
    SuppressionCreate,
    SuppressionDecision,
    SuppressionDetail,
    SuppressionEnd,
    SuppressionEvidence,
    SuppressionEvidenceQuery,
    SuppressionFlag,
    SuppressionMatchQuery,
    SuppressionMatchRecord,
    SuppressionPreview,
    SuppressionPreviewRequest,
    SuppressionQuery,
    SuppressionRenew,
    SuppressionReview,
    SuppressionSuspendAll,
    SuppressionSuspendAllResult,
    SuppressionWithdraw,
)

router = APIRouter(prefix=API_PREFIX)

READ = "suppressions_read"
MUTATE = "suppressions_mutate"
PREVIEW = "suppressions_preview"
STATE_KEY = "suppressions_rate_limiter"


def _limiter(settings: SuppressionApiSettings) -> RateLimiter:
    return RateLimiter(
        limits={
            READ: settings.reads_per_minute,
            MUTATE: settings.mutations_per_minute,
            PREVIEW: settings.previews_per_minute,
        }
    )


def install(app: FastAPI) -> None:
    setattr(app.state, STATE_KEY, _limiter(SuppressionApiSettings()))


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, STATE_KEY, None)
    if not isinstance(limiter, RateLimiter):
        limiter = _limiter(SuppressionApiSettings())
        setattr(request.app.state, STATE_KEY, limiter)
    return limiter


def get_guardrails() -> service.GuardrailsInForce:
    """The ``detection`` guardrails of this request's snapshot; tests override it."""
    return service.in_force()


async def committed[T](session: AsyncSession, answer: T) -> T:
    """``answer`` once the request's change is committed, so it never leaves first."""
    await session.commit()
    return answer


LimiterDep = Annotated[RateLimiter, Depends(get_rate_limiter)]
GuardrailsDep = Annotated[service.GuardrailsInForce, Depends(get_guardrails)]
SettingsDep = Annotated[SuppressionApiSettings, Depends(get_suppression_settings)]
ConfigSettingsDep = Annotated[ConfigApiSettings, Depends(get_config_settings)]
"""The ``detection`` owner team (``owner_for``): who decides the SOC lead step (Q1)."""
SuppressionPath = Annotated[SuppressionId, Path(alias="suppressionId")]
MatchPath = Annotated[int, Path(alias="matchId", ge=1)]


@contract_route(router, "previewSuppression")
async def preview_suppression(
    body: SuppressionPreviewRequest,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
    settings: SettingsDep,
    force: GuardrailsDep,
) -> SuppressionPreview:
    limiter.check(principal.user_id, PREVIEW)
    seen = await previews.compute(
        session,
        principal,
        body.scope,
        body.outcome,
        now,
        max_rows=settings.preview_max_rows,
        guardrails=force.guardrails,
    )
    steps, refusals = await service.preview_checks(session, principal, body, now, force, seen)
    return seen.model_copy(update={"approval_steps": steps, "refusals": refusals})


@contract_route(router, "createSuppression")
async def create_suppression(
    body: SuppressionCreate,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
    settings: SettingsDep,
    force: GuardrailsDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    created = await service.create(
        session, principal, body, now, guardrails=force, max_rows=settings.preview_max_rows
    )
    return await committed(session, created)


@contract_route(router, "listSuppressions")
async def list_suppressions(
    query: Annotated[SuppressionQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Page[Suppression]:
    limiter.check(principal.user_id, READ)
    return await reads.list_suppressions(session, principal, query, now)


@contract_route(router, "getSuppressionEvidence")
async def get_suppression_evidence(
    query: Annotated[SuppressionEvidenceQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SuppressionEvidence:
    limiter.check(principal.user_id, MUTATE)
    return await reads.evidence(session, principal, query, now)


@contract_route(router, "getSuppressionContext")
async def get_suppression_context(
    query: Annotated[SuppressionContextQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SuppressionContext:
    limiter.check(principal.user_id, READ)
    return await reads.context(session, principal, query, now)


@contract_route(router, "suspendAllSuppressions")
async def suspend_all_suppressions(
    body: SuppressionSuspendAll,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SuppressionSuspendAllResult:
    limiter.check(principal.user_id, MUTATE)
    return await committed(session, await lifecycle.suspend_all(session, principal, body, now))


@contract_route(router, "getSuppression")
async def get_suppression(
    suppression_id: SuppressionPath,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> SuppressionDetail:
    limiter.check(principal.user_id, READ)
    return await reads.detail(session, principal, suppression_id, now)


@contract_route(router, "listSuppressionMatches")
async def list_suppression_matches(
    suppression_id: SuppressionPath,
    query: Annotated[SuppressionMatchQuery, Query()],
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Page[SuppressionMatchRecord]:
    limiter.check(principal.user_id, READ)
    return await reads.matches(session, principal, suppression_id, query, now)


@contract_route(router, "decideSuppression")
async def decide_suppression(
    suppression_id: SuppressionPath,
    body: SuppressionDecision,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
    force: GuardrailsDep,
    config: ConfigSettingsDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    decided = await lifecycle.decide(
        session, principal, suppression_id, body, now, guardrails=force, config=config
    )
    return await committed(session, decided)


@contract_route(router, "renewSuppression")
async def renew_suppression(
    suppression_id: SuppressionPath,
    body: SuppressionRenew,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
    settings: SettingsDep,
    force: GuardrailsDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    renewal = await lifecycle.renew(
        session,
        principal,
        suppression_id,
        body,
        now,
        guardrails=force,
        max_rows=settings.preview_max_rows,
    )
    return await committed(session, renewal)


@contract_route(router, "endSuppression")
async def end_suppression(
    suppression_id: SuppressionPath,
    body: SuppressionEnd,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    ended = await lifecycle.end(session, principal, suppression_id, body, now)
    return await committed(session, ended)


@contract_route(router, "withdrawSuppression")
async def withdraw_suppression(
    suppression_id: SuppressionPath,
    body: SuppressionWithdraw,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    withdrawn = await lifecycle.withdraw(session, principal, suppression_id, body, now)
    return await committed(session, withdrawn)


@contract_route(router, "reviewSuppression")
async def review_suppression(
    suppression_id: SuppressionPath,
    body: SuppressionReview,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
    force: GuardrailsDep,
    config: ConfigSettingsDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    reviewed = await lifecycle.review(
        session, principal, suppression_id, body, now, guardrails=force, config=config
    )
    return await committed(session, reviewed)


@contract_route(router, "flagSuppressionMatch")
async def flag_suppression_match(
    suppression_id: SuppressionPath,
    match_id: MatchPath,
    body: SuppressionFlag,
    session: SessionDep,
    principal: PrincipalDep,
    now: NowDep,
    limiter: LimiterDep,
) -> Suppression:
    limiter.check(principal.user_id, MUTATE)
    flagged = await lifecycle.flag(session, principal, suppression_id, match_id, body, now)
    return await committed(session, flagged)
