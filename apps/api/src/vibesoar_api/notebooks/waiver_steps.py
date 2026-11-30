"""The read shadow waiver's steps (AN-048, ADR 0018 K7 amendment of 2026-11-20).

- ``listNotebookShadowWaivers`` (``notebook.read``): whether the version's shadow may be
  waived now and the pair a request binds to, and its waivers, newest first: the version's
  history of the waiver (every request and decision, from the rows each step wrote).
- ``requestNotebookShadowWaiver`` (``notebook.deploy``): a reason, and the PROD version and
  endpoint pair the requester saw. 409 ``waiver_not_applicable`` (not a Bronze intake or
  requests version, or no PROD version), ``not_in_test``, ``endpoint_unchanged``,
  ``waiver_stale`` (the view is stale), ``waiver_exists``.
- ``decideNotebookShadowWaiver`` (``notebook.promote``): approve or reject with a note, by
  someone who passes the promotion's four eyes and is not the requester: 403
  ``own_waiver_request``, ``own_commit``, ``own_contribution``, ``own_deployment``,
  ``promoter_not_admin``; 409 ``waiver_decided``, ``waiver_stale``, ``endpoint_unchanged``.
  An approval ends the version's running shadow rows (``aborted``): the worker stops
  reading the candidate on the PROD instance, where it is refused anyway.

Each step writes **one** outbox event (one audit record) and no activity entry: a version
is no work item (BD-001). The record carries ids, the endpoint hashes and the SHA-256 of the
reason or note, never their text. The steps are refused before anything is written.
"""

import uuid
from datetime import datetime

from knots.repository import ContentRepository
from pydantic import JsonValue
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import events, lifecycle, rules, waivers
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_api.notebooks.storage import RequestNotebook, conflict, not_found, require
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.connector_content import ConnectorShadowStatus
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
    AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
    SHADOW_KINDS,
    NotebookRefusal,
    ShadowWaiver,
    ShadowWaiverDecision,
    ShadowWaiverDecisionKind,
    ShadowWaiverEligibility,
    ShadowWaiverRequest,
    ShadowWaivers,
    ShadowWaiverStatus,
)
from vibesoar_db import models as db
from vibesoar_policy.model import Action, ResourceKind
from vibesoar_policy.notebooks import (
    NotebookVersionFacts,
    shadow_waiver_decision_allowed,
    shadow_waiver_eligibility,
    shadow_waiver_request_allowed,
    waiver_binds,
)


async def _facts(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    found: RequestNotebook,
    number: int,
    repository: ContentRepository,
    *,
    strict: bool,
) -> NotebookVersionFacts:
    return await lifecycle.version_facts(
        session, principal, flows, content, settings, found, number, repository, strict=strict
    )


def _eligibility(facts: NotebookVersionFacts) -> ShadowWaiverEligibility:
    refusal = shadow_waiver_eligibility(facts)
    pair, connector = facts.endpoints, facts.connector
    return ShadowWaiverEligibility(
        applicable=refusal is None,
        refusal=refusal,
        prod_version=None if connector is None else connector.prod_version,
        endpoints=None if pair is None or not pair.changed else pair.to_contract(),
    )


async def _views(
    session: AsyncSession,
    found: RequestNotebook,
    number: int,
    found_rows: list[db.NotebookShadowWaiver],
    facts: NotebookVersionFacts | None,
) -> list[ShadowWaiver]:
    numbers = await waivers.prod_numbers(session, {r.prod_version_id for r in found_rows})
    return [
        waivers.view(
            r,
            notebook_id=found.notebook_id,
            version=number,
            kind=found.kind,
            prod_version=numbers.get(r.prod_version_id, 1),
            binding=None if facts is None else waiver_binds(facts, waivers.facts_of(r)),
        )
        for r in found_rows
    ]


async def _request_notebook(
    session: AsyncSession, capability: Capability, stem: str, *, lock: bool = False
) -> RequestNotebook:
    found = await require(session, capability, stem, lock=lock)
    if not isinstance(found, RequestNotebook):
        raise conflict(
            "Only a Bronze intake or requests version has a read shadow to waive",
            NotebookRefusal.WAIVER_NOT_APPLICABLE.value,
        )
    return found


async def list_waivers(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    repository: ContentRepository,
) -> ShadowWaivers:
    """The version's read shadow waivers. A version that does not exist is a 404, whatever
    the notebook's kind."""
    rules.require_reader(principal)
    found = await require(session, capability, stem)
    if not isinstance(found, RequestNotebook):
        found.version(number)
        return ShadowWaivers(
            eligibility=ShadowWaiverEligibility(
                applicable=False, refusal=NotebookRefusal.WAIVER_NOT_APPLICABLE
            )
        )
    row = found.version(number)
    found_rows = await waivers.rows(session, row.id)
    if row.commit_sha is None or row.compiled_sha256 is None:
        eligibility = ShadowWaiverEligibility(
            applicable=False, refusal=NotebookRefusal.WAIVER_NOT_APPLICABLE
        )
        return ShadowWaivers(
            eligibility=eligibility,
            waivers=await _views(session, found, number, found_rows, None),
        )
    facts = await _facts(
        session, principal, flows, content, settings, found, number, repository, strict=False
    )
    return ShadowWaivers(
        eligibility=_eligibility(facts),
        waivers=await _views(session, found, number, found_rows, facts),
    )


def _payload(
    found: RequestNotebook, row: db.ConnectorVersion, waiver: db.NotebookShadowWaiver
) -> dict[str, JsonValue]:
    """Ids, versions and hashes: never the reason, the note or an endpoint value."""
    return {
        "notebookId": found.notebook_id,
        "kind": found.kind.value,
        "version": row.version,
        "commitSha": row.commit_sha,
        "notebookSha256": row.content_sha256,
        "author": row.author_id,
        "waiverId": str(waiver.id),
        "shadowKind": SHADOW_KINDS[found.kind].value,
        "prodVersionId": str(waiver.prod_version_id),
        "deployedAt": waiver.deployed_at.isoformat(),
        "prodEndpointSha256": waiver.prod_endpoint_sha256,
        "candidateEndpointSha256": waiver.candidate_endpoint_sha256,
        "apiRootChanged": waiver.api_root_changed,
        "instanceChanged": waiver.instance_changed,
        "requestedBy": waiver.requested_by,
        "reasonSha256": waivers.sha256(waiver.reason),
    }


async def request_waiver(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    body: ShadowWaiverRequest,
    repository: ContentRepository,
    now: datetime,
) -> ShadowWaiver:
    """A waiver request of the version in TEST, bound to what the requester saw. The policy
    already refuses a version without endpoints, deployment or PROD version; the conflict
    after it only narrows the types."""
    rules.require(principal, Action.NOTEBOOK_DEPLOY, ResourceKind.NOTEBOOK_VERSION)
    found = await _request_notebook(session, capability, stem, lock=True)
    row = found.version(number)
    facts = await _facts(
        session, principal, flows, content, settings, found, number, repository, strict=True
    )
    decision = shadow_waiver_request_allowed(principal, facts, body)
    if decision.refusal is not None:
        raise lifecycle.refuse(decision.refusal, f"Shadow waiver refused: {decision.refusal.value}")
    pair, deployed_at, prod_id = facts.endpoints, row.deployed_at, facts.prod_version_id
    if pair is None or deployed_at is None or prod_id is None:
        raise conflict("Shadow waiver refused: waiver_not_applicable", "waiver_not_applicable")
    await ensure_caller(session, principal)
    waiver = db.NotebookShadowWaiver(
        id=uuid.uuid4(),
        version_id=row.id,
        prod_version_id=uuid.UUID(prod_id),
        deployed_at=deployed_at,
        shadow_kind=SHADOW_KINDS[found.kind].value,
        prod_endpoint_sha256=pair.prod_sha256,
        candidate_endpoint_sha256=pair.candidate_sha256,
        api_root_changed=pair.api_root_changed,
        instance_changed=pair.instance_changed,
        requested_by=principal.user_id,
        requested_at=now,
        reason=body.reason,
        status=ShadowWaiverStatus.REQUESTED.value,
        decision_note="",
    )
    savepoint = await session.begin_nested()
    session.add(waiver)
    try:
        await session.flush()
    except IntegrityError:
        await savepoint.rollback()
        raise conflict("Shadow waiver refused: waiver_exists", "waiver_exists") from None
    await savepoint.commit()
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_SHADOW_WAIVER_REQUESTED,
        events.AGGREGATE_VERSION,
        events.version_aggregate(found.notebook_id, number),
        _payload(found, row, waiver),
    )
    await session.flush()
    [shown] = await _views(session, found, number, [waiver], facts)
    return shown


async def decide_waiver(
    session: AsyncSession,
    principal: Principal,
    flows: FlowApiSettings,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    waiver_id: str,
    body: ShadowWaiverDecision,
    repository: ContentRepository,
    now: datetime,
) -> ShadowWaiver:
    """The second person's decision. An approval ends the version's running shadows."""
    rules.require(principal, Action.NOTEBOOK_PROMOTE, ResourceKind.NOTEBOOK_VERSION)
    found = await _request_notebook(session, capability, stem, lock=True)
    row = found.version(number)
    waiver = await session.scalar(
        select(db.NotebookShadowWaiver)
        .where(
            db.NotebookShadowWaiver.id == uuid.UUID(waiver_id),
            db.NotebookShadowWaiver.version_id == row.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if waiver is None:
        raise not_found("Shadow waiver")
    facts = await _facts(
        session, principal, flows, content, settings, found, number, repository, strict=True
    )
    decision = shadow_waiver_decision_allowed(principal, facts, waivers.facts_of(waiver), body)
    if decision.refusal is not None:
        raise lifecycle.refuse(
            decision.refusal, f"Shadow waiver decision refused: {decision.refusal.value}"
        )
    await ensure_caller(session, principal)
    approved = body.decision is ShadowWaiverDecisionKind.APPROVE
    waiver.status = (ShadowWaiverStatus.APPROVED if approved else ShadowWaiverStatus.REJECTED).value
    waiver.decided_by, waiver.decided_at = principal.user_id, now
    waiver.decision_note = body.note
    await session.flush()
    aborted: list[JsonValue] = []
    if approved:
        ended = await session.scalars(
            update(db.ConnectorShadowRun)
            .where(
                db.ConnectorShadowRun.version_id == row.id,
                db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
            )
            .values(status=ConnectorShadowStatus.ABORTED, ended_at=now)
            .returning(db.ConnectorShadowRun.id)
            .execution_options(synchronize_session=False)
        )
        aborted = [str(i) for i in sorted(ended)]
    payload = _payload(found, row, waiver)
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_SHADOW_WAIVER_DECIDED,
        events.AGGREGATE_VERSION,
        events.version_aggregate(found.notebook_id, number),
        {
            **payload,
            "decision": body.decision.value,
            "decidedBy": principal.user_id,
            "noteSha256": waivers.sha256(body.note),
            "abortedShadowRunIds": aborted,
        },
    )
    await session.flush()
    refreshed = await _facts(
        session, principal, flows, content, settings, found, number, repository, strict=False
    )
    [shown] = await _views(session, found, number, [waiver], refreshed)
    return shown


__all__ = ["decide_waiver", "list_waivers", "request_waiver"]
