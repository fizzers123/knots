"""Activations outside the routes: the baseline on first start, break-glass, and the
release check of ``vs-connectors`` (ADR 0018 sections 5, 8 and 9).

- **Baseline** (section 9, step 5): on the first start with no activation of a connector,
  its shipped baseline definition becomes version 1 in PROD, activated by KNOTS
  (``connector.baseline_activated`` with its compiled hash). No four-eyes: its golden
  wire log equals the code that ran before (CN-013).
- **Break-glass** (runbook): ``vs-connectors activate`` re-activates a version that was in
  PROD before, and ``vs-connectors stop`` stops a connector, on the host with the database
  owner role when nobody can sign in. Both write ``connector.break_glass`` and chain it at
  once; the CLI then signs an audit checkpoint. The banner stays: for ``activate`` until
  the next promotion or rollback, for ``stop`` until a person resumes it (any platform
  admin or SOC lead: the break-glass actor is nobody's login).
- **Check** (``vs-connectors check``): every PROD definition against this release's code:
  its stored value hashes the same, passes today's kinds and guardrail suite, and its
  files at the commit (or the shipped baseline) still compile to the same hash.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import structlog
from fastapi import FastAPI
from knots.repository import ContentRepository, RepositoryError
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import common, files, store, validation
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_connector_sdk.content import DefinitionRefusedError, compile_definition, read_folder
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_BREAK_GLASS,
    CODE_CONNECTORS,
    ConnectorActivationKind,
    ConnectorCheckKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db

log = structlog.get_logger("vibesoar.connector_content")

KNOTS = "knots"
"""Who activates the baseline: KNOTS itself (``author_id`` and ``activated_by``)."""
BREAK_GLASS_ACTOR = "break-glass"
"""``activated_by`` of a break-glass activation; the operating system login is in the
event (``os:<login>``)."""
BASELINE_LOCK = 0x4B434E42
"""The advisory lock key of the baseline activation: ``KCNB`` in ASCII."""


class ActivationError(RuntimeError):
    """A break-glass or check refusal: a short reason code, never a value."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def ensure_baseline(session: AsyncSession, now: datetime, baseline_dir: Path) -> list[str]:
    """Activate the shipped baseline of every definition that has never been activated.
    Idempotent and safe in several processes (an advisory lock per transaction). A
    definition that does not compile is not activated (fail closed, CG18): it stays
    without a version and its loader reports it unavailable. Returns the connectors it
    activated."""
    done: list[str] = []
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": BASELINE_LOCK})
    for connector_id in files.baseline_ids(baseline_dir):
        if connector_id in CODE_CONNECTORS:
            continue
        if await store.latest_switch(session, connector_id) is not None:
            continue
        if await store.prod_row(session, connector_id) is not None:
            continue
        try:
            found = files.baseline_files(baseline_dir, connector_id)
            folder = read_folder(connector_id, found.files)
            compilation = compile_definition(
                folder.definition, scripts=folder.scripts, expected_id=connector_id
            )
        except (RepositoryError, DefinitionRefusedError) as error:
            log.warning(
                "connector baseline not activated",
                connector_id=connector_id,
                error_type=type(error).__name__,
            )
            continue
        digest = compilation.sha256
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=connector_id,
            version=await store.last_number(session, connector_id) + 1,
            origin=ConnectorVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=found.content_sha256,
            compiled=store.stored(compilation.canonical_json),
            compiled_sha256=digest,
            script_hashes=[
                s.model_dump(mode="json", by_alias=True)
                for s in validation.script_hashes(compilation, found)
            ],
            schema_version=compilation.compiled.schema_version,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.IN_PROD,
            author_id=KNOTS,
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        session.add(row)
        await session.flush()
        for kind in (
            ConnectorCheckKind.SCHEMA,
            ConnectorCheckKind.COMPILE,
            ConnectorCheckKind.KINDS,
            ConnectorCheckKind.GUARDRAILS,
        ):
            session.add(
                db.ConnectorCheck(
                    version_id=row.id,
                    kind=kind,
                    passed=True,
                    compiled_sha256=None if kind is ConnectorCheckKind.SCHEMA else digest,
                    failures=[],
                    failure_count=0,
                    checked_at=now,
                )
            )
        activation = db.ConnectorActivation(
            id=uuid.uuid4(),
            connector_id=connector_id,
            version_id=row.id,
            from_version_id=None,
            kind=ConnectorActivationKind.BASELINE,
            activated_by=KNOTS,
            activated_at=now,
        )
        session.add(activation)
        await session.flush()
        common.emit_step(
            session,
            None,
            AUDIT_BASELINE_ACTIVATED,
            row,
            common.payload(row, activationId=str(activation.id)),
        )
        await session.flush()
        done.append(connector_id)
    return done


STATE_KEY = "connector_baseline_hook"


def install_baseline(
    app: FastAPI,
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    settings: ConnectorContentSettings,
) -> None:
    """Wrap the app's lifespan: activate the baseline once at start. A database that is
    not reachable yet only logs, whatever the error, so it never blocks the start; the
    next start tries again."""
    if getattr(app.state, STATE_KEY, False):
        return
    setattr(app.state, STATE_KEY, True)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        try:
            async with session_factory() as session, session.begin():
                activated = await ensure_baseline(session, datetime.now(UTC), settings.baseline_dir)
            if activated:
                log.info("connector baseline activated", connectors=len(activated))
        except Exception as error:
            log.warning("connector baseline not activated", error_type=type(error).__name__)
        async with previous(application):
            yield

    app.router.lifespan_context = lifespan


async def break_glass_pending(session: AsyncSession, connector_id: str) -> bool:
    """The banner flag of ``activate``: the last switch was a break-glass, and no
    promotion or rollback through the life cycle has followed."""
    latest = await store.latest_switch(session, connector_id)
    return latest is not None and latest.kind is ConnectorActivationKind.BREAK_GLASS


@dataclass(frozen=True)
class BreakGlassResult:
    connector_id: str
    kind: ConnectorActivationKind
    version: int
    from_version: int | None
    activation_id: str
    compiled_sha256: str


def _reason(reason: str) -> str:
    if not reason.strip():
        raise ActivationError("reason_required")
    return reason[:2000]


async def break_glass(
    session: AsyncSession,
    *,
    connector_id: str,
    number: int,
    reason: str,
    operator: str,
    now: datetime,
) -> BreakGlassResult:
    """Re-activate ``number``, a version that was in PROD before, without the life cycle.
    Fail closed: the value must hash to its record and pass today's kinds and guardrail
    suite (CG18). The caller commits and signs a checkpoint.

    A connector without a PROD version has none to restore: its first activation is the
    baseline's. CN-T5 holds for break-glass too: a promotion that blocked the restore of
    what it replaced (a security fix) blocks every version before it (CN-040 security
    review)."""
    why = _reason(reason)
    prod = await store.prod_row(session, connector_id, lock=True)
    target = await session.scalar(
        select(db.ConnectorVersion)
        .where(
            db.ConnectorVersion.connector_id == connector_id,
            db.ConnectorVersion.version == number,
        )
        .with_for_update()
    )
    if target is None:
        raise ActivationError("unknown_version")
    if prod is None:
        raise ActivationError("no_prod_version")
    if prod.id == target.id:
        raise ActivationError("already_in_prod")
    was_prod = target.promoted_at is not None or target.origin is ConnectorVersionOrigin.BASELINE
    if target.status is not ConnectorVersionStatus.RETIRED or not was_prod:
        raise ActivationError("never_in_prod")
    blocked = await session.scalar(
        select(db.ConnectorVersion.version)
        .where(
            db.ConnectorVersion.connector_id == connector_id,
            db.ConnectorVersion.version > target.version,
            db.ConnectorVersion.restore_previous == RestorePrevious.BLOCKED,
        )
        .limit(1)
    )
    if blocked is not None:
        raise ActivationError("restore_blocked")
    data = store.compiled_bytes(target)
    if data is None or target.compiled_sha256 is None or not store.compiled_ok(target):
        raise ActivationError("hash_mismatch")
    today = await asyncio.to_thread(validation.check_today, data, target.compiled_sha256)
    if not today.passed:
        raise ActivationError(today.reason or "guardrails_failed")
    prod.status = ConnectorVersionStatus.RETIRED
    await session.flush()
    target.status = ConnectorVersionStatus.IN_PROD
    await session.flush()
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version_id=target.id,
        from_version_id=prod.id,
        kind=ConnectorActivationKind.BREAK_GLASS,
        activated_by=BREAK_GLASS_ACTOR,
        activated_at=now,
        reason=why,
    )
    session.add(activation)
    await session.flush()
    common.emit_step(
        session,
        operator[:64],
        AUDIT_BREAK_GLASS,
        target,
        common.payload(
            target,
            activation=ConnectorActivationKind.BREAK_GLASS.value,
            fromVersion=prod.version,
            activationId=str(activation.id),
            reason=why,
            tool="vs-connectors",
            bannerPending=True,
        ),
    )
    await session.flush()
    return BreakGlassResult(
        connector_id,
        ConnectorActivationKind.BREAK_GLASS,
        target.version,
        prod.version,
        str(activation.id),
        target.compiled_sha256,
    )


async def break_glass_stop(
    session: AsyncSession, *, connector_id: str, reason: str, operator: str, now: datetime
) -> BreakGlassResult:
    """Stop every call to the connector at once (K18) without a person signed in."""
    why = _reason(reason)
    prod = await store.prod_row(session, connector_id, lock=True)
    if prod is None:
        raise ActivationError("no_prod_version")
    if await store.open_stop(session, connector_id) is not None:
        raise ActivationError("already_stopped")
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version_id=prod.id,
        kind=ConnectorActivationKind.STOP,
        activated_by=BREAK_GLASS_ACTOR,
        activated_at=now,
        reason=why,
    )
    session.add(activation)
    await session.flush()
    common.emit_step(
        session,
        operator[:64],
        AUDIT_BREAK_GLASS,
        prod,
        common.payload(
            prod,
            activation=ConnectorActivationKind.STOP.value,
            activationId=str(activation.id),
            reason=why,
            tool="vs-connectors",
            bannerPending=True,
        ),
    )
    await session.flush()
    return BreakGlassResult(
        connector_id,
        ConnectorActivationKind.STOP,
        prod.version,
        None,
        str(activation.id),
        prod.compiled_sha256 or "",
    )


@dataclass
class Report:
    passed: bool = True
    lines: list[dict[str, JsonValue]] = field(default_factory=list)

    def add(self, check: str, ok: bool, **details: JsonValue) -> None:
        self.passed = self.passed and ok
        self.lines.append({"check": check, "passed": ok, **details})


def _recompile(found: files.ConnectorFiles) -> str:
    folder = read_folder(found.connector_id, found.files)
    return compile_definition(
        folder.definition, scripts=folder.scripts, expected_id=found.connector_id
    ).sha256


async def check_prod(
    session: AsyncSession,
    repository: ContentRepository | None,
    settings: ConnectorContentSettings,
) -> Report:
    """``vs-connectors check``: every PROD definition against this release's code. A
    definition that would no longer compile blocks the upgrade instead of failing at
    start."""
    report = Report()
    for connector_id in await store.known_connectors(session):
        prod = await store.prod_row(session, connector_id)
        if prod is None:
            report.add(f"{connector_id}:prod", False, reason="no_prod_version")
            continue
        data = store.compiled_bytes(prod)
        if data is None or prod.compiled_sha256 is None or not store.compiled_ok(prod):
            report.add(f"{connector_id}:hash", False, version=prod.version, reason="hash_mismatch")
            continue
        today = await asyncio.to_thread(validation.check_today, data, prod.compiled_sha256)
        report.add(
            f"{connector_id}:kinds-and-guardrails",
            today.passed,
            version=prod.version,
            reason=today.reason,
            refusalPaths=list(today.paths),
        )
        try:
            if prod.commit_sha is None:
                found = files.baseline_files(settings.baseline_dir, connector_id)
            elif repository is None:
                continue
            else:
                found = await files.files_at(repository, connector_id, prod.commit_sha)
        except RepositoryError:
            report.add(f"{connector_id}:recompile", False, reason="repository_unavailable")
            continue
        if found.content_sha256 != prod.content_sha256:
            report.add(
                f"{connector_id}:recompile", False, version=prod.version, reason="hash_mismatch"
            )
            continue
        try:
            again = await asyncio.to_thread(_recompile, found)
        except DefinitionRefusedError as error:
            report.add(
                f"{connector_id}:recompile",
                False,
                version=prod.version,
                reason=error.refusals[0].reason.value,
                refusalPaths=[r.path for r in error.refusals[:20]],
            )
            continue
        report.add(
            f"{connector_id}:recompile",
            again == prod.compiled_sha256,
            version=prod.version,
            compiledSha256=again,
        )
    return report
