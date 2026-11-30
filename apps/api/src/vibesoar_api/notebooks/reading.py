"""The read routes of a notebook: the notebook with its versions, a version as reviewers
read it, the evidence bundle for internal audit and the kernel page.

A version's documents are its committed files, read from git at its commit and hashed
again: the notebook rendered read only (markdown through the platform's pipeline, code as
plain text, outputs cleared), its ``metadata.knots`` (declared request templates, never a
rendered path) and its test as plain text. Nothing here holds a secret, an instance URL or
a product response.
"""

import asyncio
from datetime import datetime, timedelta
from typing import Final

from knots.repository import ContentRepository
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.flows.render import rendered
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import events, facts, owners, rules, views, waivers
from vibesoar_api.notebooks.baseline import ShippedUnreadableError, shipped_notebook
from vibesoar_api.notebooks.content import NotebookAt
from vibesoar_api.notebooks.settings import KernelSettings, MiB, NotebookSettings
from vibesoar_api.notebooks.storage import (
    FlowNotebook,
    Found,
    RequestNotebook,
    conflict,
    not_found,
    require,
)
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError, read_notebook
from vibesoar_contracts.connector_content import ConnectorVersionStatus
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import MAX_TEST_TEXT
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_EVIDENCE_READ,
    KernelConfinement,
    KernelState,
    KernelStatus,
    Notebook,
    NotebookEvidence,
    NotebookKind,
    NotebookMeta,
    NotebookPromotionGate,
    NotebookVersion,
    NotebookVersionDetail,
    ShadowWaiver,
)
from vibesoar_db import models as db
from vibesoar_policy.model import Action, ResourceKind

LEASE_TTL: Final = timedelta(seconds=15)
KERNEL_PREFIX: Final = {
    NotebookKind.BRONZE_INTAKE: "intake",
    NotebookKind.BRONZE_REQUESTS: "requests",
    NotebookKind.GOLD: "gold",
}


async def get_notebook(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    stem: str,
    repository: ContentRepository,
) -> Notebook:
    rules.require_reader(principal)
    return await views.notebook_view(session, await require(session, capability, stem), repository)


async def _shown(
    session: AsyncSession, found: Found, number: int, repository: ContentRepository
) -> NotebookVersion:
    shown = next(
        (v for v in await views.versions_of(session, found, repository) if v.version == number),
        None,
    )
    if shown is None:
        raise not_found("Notebook version")
    return shown


def _meta(at: NotebookAt) -> NotebookMeta:
    if at.meta is not None:
        return at.meta
    try:
        return read_notebook(at.capability, at.stem, at.data).meta
    except NotebookRefusedError:
        raise conflict("The version's metadata cannot be read", "not_validated") from None


async def _owner_in_team(
    session: AsyncSession,
    principal: Principal,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    repository: ContentRepository,
) -> str | None:
    """The owner team in force of ``capability`` when the caller is an owner reviewer in it
    (ADR 0024), else ``None``. A reader needs none."""
    if rules.reader(principal) or not rules.owner_reviewer(principal):
        return None
    owner = await owners.in_force(session, repository, settings, content.owner_group, capability)
    return owner if owner is not None and owner in principal.group_ids else None


async def _under_review(
    found: Found, number: int, owner: str, repository: ContentRepository
) -> bool:
    """A request notebook's version in TEST whose change needs the owner: its flag, an Act
    notebook, or a change of the owner team in force (``owner``)."""
    if not isinstance(found, RequestNotebook):
        return False
    row = found.version(number)
    if row.status is not ConnectorVersionStatus.IN_TEST:
        return False
    if bool(row.owner_approval_required) or found.kind is NotebookKind.ACT:
        return True
    declared = await owners.declared_at(repository, found.capability, row.commit_sha)
    return declared is not None and declared != owner


async def _baseline_files(
    settings: NotebookSettings, capability: Capability, stem: str, content_sha256: str
) -> NotebookAt:
    """NB-070: a baseline version (activated by KNOTS from the release, no commit) is read
    from the shipped folder it was activated from, and only while the shipped notebook's
    SHA-256 is still the version's: 409 ``repository_unavailable`` without the folder or
    the notebook, ``hash_mismatch`` for other bytes, ``content_unreadable`` with the path
    for one of its own unreadable files (AN-087). Never someone else's file."""
    try:
        at = await asyncio.to_thread(shipped_notebook, settings.baseline_dir, capability, stem)
    except ShippedUnreadableError as error:
        raise conflict(
            "The shipped file cannot be read", "content_unreadable", path=error.path
        ) from None
    if at is None:
        raise conflict("The shipped baseline cannot be read", "repository_unavailable")
    if at.sha256 != content_sha256:
        raise conflict("The shipped file does not match its version", "hash_mismatch")
    return at


async def get_version(
    session: AsyncSession,
    principal: Principal,
    content: ConnectorContentSettings,
    settings: NotebookSettings,
    capability: Capability,
    stem: str,
    number: int,
    repository: ContentRepository,
) -> NotebookVersionDetail:
    owner = await _owner_in_team(session, principal, content, settings, capability, repository)
    rules.require_version_route(principal, owner)
    found = await require(session, capability, stem)
    found.version(number)
    reviewing = owner is not None and await _under_review(found, number, owner, repository)
    rules.require_version_read(principal, reviewing)
    shown = await _shown(session, found, number, repository)
    if isinstance(found, FlowNotebook):
        row = found.version(number)
        if views.is_history(row):
            raise not_found("Notebook version")
        at = await facts.verified_files(
            repository, capability, stem, row.commit_sha, row.notebook_sha256
        )
    else:
        crow = found.version(number)
        if crow.commit_sha is None:
            at = await _baseline_files(settings, capability, stem, crow.content_sha256)
        else:
            at = await facts.verified_files(
                repository, capability, stem, crow.commit_sha, crow.content_sha256
            )
        shown = shown.model_copy(
            update={
                "test_sha256": at.test_sha256,
                "requests_sha256": at.requests_sha256,
                "manifest_sha256": at.manifest_sha256,
                "code_sha256": at.code_sha256,
            }
        )
    test = "" if at.test is None else at.test.decode("utf-8", errors="replace")[:MAX_TEST_TEXT]
    return NotebookVersionDetail(
        version=shown, meta=_meta(at), notebook=rendered(at.data), test_source=test
    )


async def get_evidence(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    stem: str,
    number: int,
    repository: ContentRepository,
    now: datetime,
) -> NotebookEvidence:
    """What internal audit needs for one version, as one bundle; reading it is audited
    (``notebook.evidence_read``, NFR-06). Its waivers carry no binding: the stored gate names
    the waiver its shadow passed on."""
    rules.require(principal, Action.NOTEBOOK_EVIDENCE_READ, ResourceKind.NOTEBOOK_VERSION)
    found = await require(session, capability, stem)
    found.version(number)
    shown = await _shown(session, found, number, repository)
    gate: NotebookPromotionGate | None = None
    promoted = (await events.promotions(session, found.notebook_id)).get(number)
    if promoted is not None:
        try:
            candidate = NotebookPromotionGate.model_validate(promoted.get("gate"))
        except ValidationError:
            candidate = None
        if candidate is not None and candidate.allowed and candidate.version == number:
            gate = candidate
    approvals: list[str] = []
    tests: list[str] = []
    scenarios: list[str] = []
    shadows: list[str] = []
    canaries: list[str] = []
    waived: list[ShadowWaiver] = []
    if isinstance(found, RequestNotebook):
        row = found.version(number)
        approvals = [str(a.id) for a in await facts.owner_approvals(session, row)]
        waiver_rows = await waivers.rows(session, row.id)
        numbers = await waivers.prod_numbers(session, {w.prod_version_id for w in waiver_rows})
        waived = [
            waivers.view(
                w,
                notebook_id=found.notebook_id,
                version=number,
                kind=found.kind,
                prod_version=numbers.get(w.prod_version_id, 1),
                binding=None,
            )
            for w in waiver_rows
        ]
        tests = [
            str(i)
            for i in await session.scalars(
                select(db.ConnectorTestRun.id).where(db.ConnectorTestRun.version_id == row.id)
            )
        ]
        scenarios = [
            str(i)
            for i in await session.scalars(
                select(db.ConnectorScenarioRun.id).where(
                    db.ConnectorScenarioRun.version_id == row.id
                )
            )
        ]
        shadows = [
            str(i)
            for i in await session.scalars(
                select(db.ConnectorShadowRun.id).where(db.ConnectorShadowRun.version_id == row.id)
            )
        ]
    else:
        flow_id = found.flow.id
        scenarios = [
            str(i)
            for i in await session.scalars(
                select(db.ScenarioRun.id).where(
                    db.ScenarioRun.flow_id == flow_id, db.ScenarioRun.version == number
                )
            )
        ]
        shadows = [
            str(i)
            for i in await session.scalars(
                select(db.ShadowRun.id).where(
                    db.ShadowRun.flow_id == flow_id, db.ShadowRun.candidate_version == number
                )
            )
        ]
        canaries = [
            str(i)
            for i in await session.scalars(
                select(db.CanaryRun.id).where(
                    db.CanaryRun.flow_id == flow_id, db.CanaryRun.version == number
                )
            )
        ]
    equivalence: list[str] = []
    if found.kind is NotebookKind.GOLD:
        equivalence = [
            r.run_id
            for r in await facts.equivalence_runs(session, capability)
            if r.gold_version == number
        ]
    evidence = NotebookEvidence(
        version=shown,
        gate=gate,
        approval_ids=approvals[:20],
        shadow_waivers=waived,
        test_run_ids=tests[:200],
        scenario_run_ids=scenarios[:500],
        shadow_run_ids=shadows[:200],
        equivalence_run_ids=equivalence[:50],
        canary_run_ids=canaries[:200],
        generated_at=now,
    )
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_NOTEBOOK_EVIDENCE_READ,
        events.AGGREGATE_VERSION,
        events.version_aggregate(found.notebook_id, number),
        {
            "notebookId": found.notebook_id,
            "version": number,
            "gatePresent": gate is not None,
            "shadowWaiverIds": [w.id for w in waived],
            "runs": len(tests) + len(scenarios) + len(shadows) + len(canaries),
        },
    )
    await session.flush()
    return evidence


async def get_kernel(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    stem: str,
    settings: KernelSettings,
    now: datetime,
) -> KernelStatus:
    """The long-lived kernel of an intake, requests or Gold notebook: who holds its lease
    (ND6) and the host's limits. Counts and times only; the host (NB-014) keeps the rest. The
    notebook view is read without the repository, for its version numbers only."""
    rules.require_reader(principal)
    found = await require(session, capability, stem)
    prefix = KERNEL_PREFIX.get(found.kind)
    if prefix is None:
        raise not_found("Kernel")
    if isinstance(found, RequestNotebook):
        source = views.request_source(found)
        if source is None:
            raise not_found("Kernel")
        kernel_id = f"{prefix}:{source}"
        stopped = await connector_store.open_stop(session, source) is not None
    else:
        kernel_id = f"{prefix}:{capability.value}"
        stopped = False
    notebook = await views.notebook_view(session, found, None)
    lease = await session.get(db.KernelLease, kernel_id)
    live = lease is not None and lease.heartbeat_at >= now - LEASE_TTL
    requests = found.kind is NotebookKind.BRONZE_REQUESTS
    if stopped or notebook.prod_version is None:
        state = KernelState.STOPPED
    elif live:
        state = KernelState.RUNNING
    elif requests:
        state = KernelState.IDLE
    else:
        state = KernelState.STOPPED
    running = state is KernelState.RUNNING and lease is not None
    return KernelStatus(
        kernel_id=kernel_id,
        notebook_id=found.notebook_id,
        kind=found.kind,
        version=notebook.prod_version,
        state=state,
        holder=lease.holder if running and lease is not None else None,
        running_since=lease.acquired_at if running and lease is not None else None,
        interval_seconds=None if requests else settings.interval_seconds,
        tick_timeout_seconds=settings.tick_timeout_seconds,
        memory_limit_bytes=settings.memory_mb * MiB,
        restart_every_hours=settings.restart_hours,
        queue_limit=settings.queue if requests else None,
        idle_stop_minutes=settings.idle_minutes if requests else None,
        confinement=list(KernelConfinement),
    )


__all__ = ["get_evidence", "get_kernel", "get_notebook", "get_version"]
