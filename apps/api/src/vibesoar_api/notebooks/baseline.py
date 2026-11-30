"""The shipped notebooks on first start, break-glass and the release check of
``vs-notebooks`` (ADR 0021 section 9, as CN-020's ``ensure_baseline`` for connectors).

- **Baseline** (:func:`ensure_baseline`): the request notebooks the release ships in
  ``capabilities/`` (NB-020's Bronze intake and requests notebooks, later the Act
  notebooks) that compile, whose source is homed once and that were never registered:
  - on a **fresh database** (the source's connector definition has no version in PROD)
    each becomes version 1 in PROD (the next after its connector definition's numbers),
    activated by KNOTS: one ``baseline`` activation and ``notebook.baseline_activated``
    with its compiled hash. No four-eyes: NB-020's byte-exact proof stands for it;
  - on a **database with PROD connector versions** nothing is activated: the generated
    notebooks are **proposed** (``notebook.upgrade_proposed``, once per set) and reach PROD
    as the next version through the gate, from the commit of ``capabilities/`` that the
    demo reset makes as ``knots@`` (``origin: upgrade``, the sync).
  Idempotent and safe in several processes (an advisory lock per transaction). An empty or
  missing folder activates nothing. The flow kinds have no baseline: they continue their
  flows' versions (ND13), which keep their own life cycle.
- **Break-glass** (runbook): ``vs-notebooks activate`` re-activates a version of a request
  notebook that was in PROD before, ``vs-notebooks stop`` stops a source; both on the host
  with the database owner role when nobody can sign in, both ``connector.break_glass``.
- **Check** (``vs-notebooks check``): every PROD request notebook against this release's
  code: its stored value hashes the same, passes today's kinds and guardrails, and its
  files at the commit (or the shipped baseline) compile to the same hash.
"""

import asyncio
import dataclasses
import hashlib
import json
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import structlog
from fastapi import FastAPI
from knots.repository import ContentRepository, RepositoryError
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import activation as connector_activation
from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.notebooks import events, facts, sources
from vibesoar_api.notebooks.content import NotebookAt, Snapshot, read_snapshot, snapshot_of
from vibesoar_api.notebooks.storage import (
    legacy_last_number,
    legacy_prod,
    notebook_connector_ids,
    parse_storage_id,
    storage_id,
)
from vibesoar_connector_sdk.content.capability import (
    FolderUnreadableError,
    UnreadableFile,
    read_capability_directory,
)
from vibesoar_connector_sdk.content.notebooks import NotebookRefusedError
from vibesoar_contracts.connector_content import (
    AUDIT_BREAK_GLASS,
    ConnectorActivationKind,
    ConnectorCheckKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_UPGRADE_PROPOSED,
    CAPABILITIES_FOLDER,
    REQUEST_KINDS,
    NotebookKind,
    kind_of_stem,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

log = structlog.get_logger("vibesoar.notebooks")

KNOTS: Final = "knots"
BREAK_GLASS_ACTOR: Final = connector_activation.BREAK_GLASS_ACTOR
BASELINE_LOCK: Final = int.from_bytes(b"KNBB")


class ActivationError(RuntimeError):
    """A break-glass or check refusal: a short reason code, never a value."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class BaselineResult:
    activated: list[str] = field(default_factory=list)
    """Notebook ids activated as their first PROD version."""
    proposed: list[str] = field(default_factory=list)
    """Notebook ids proposed as the next version of a source's PROD connector definition."""


class ShippedUnreadableError(Exception):
    """AN-087: one of the requested notebook's own shipped files (its notebook, test,
    scenarios or the folder's ``capability.yaml``) cannot be read; only its path."""

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.path = path


def _log_unreadable(entries: tuple[UnreadableFile, ...]) -> None:
    for entry in entries:
        log.warning("notebook baseline file unreadable", path=entry.path, reason=entry.reason)


def _concerns(entry: UnreadableFile, capability: Capability, stem: str) -> bool:
    folder = f"{CAPABILITIES_FOLDER}/{capability.value}"
    in_folder = entry.path == folder or entry.path.startswith(f"{folder}/")
    return in_folder and entry.concerns(stem)


def shipped(baseline_dir: Path) -> Snapshot | None:
    """The shipped folders, checked and compiled; ``None`` when there is none. A file this
    process may not read leaves out only the notebook it belongs to and is listed in the
    snapshot's ``unavailable`` (AN-087, NFR-12)."""
    if baseline_dir.is_symlink() or not baseline_dir.is_dir():
        return None
    files: dict[Capability, dict[str, bytes]] = {}
    unavailable: list[UnreadableFile] = []
    for entry in sorted(baseline_dir.iterdir()):
        try:
            capability = Capability(entry.name)
        except ValueError:
            continue
        try:
            folder = read_capability_directory(entry, report_unreadable=True)
        except FolderUnreadableError as error:
            _log_unreadable(error.unavailable)
            unavailable.extend(error.unavailable)
            continue
        except NotebookRefusedError as error:
            log.warning(
                "notebook baseline folder refused",
                capability=capability.value,
                refusals=len(error.refusals),
            )
            continue
        _log_unreadable(folder.unavailable)
        unavailable.extend(folder.unavailable)
        files[capability] = dict(folder.files)
    return dataclasses.replace(snapshot_of("baseline", files), unavailable=tuple(unavailable))


def shipped_notebook(baseline_dir: Path, capability: Capability, stem: str) -> NotebookAt | None:
    """One notebook of the shipped folder of ``capability``, checked as the baseline read
    it; ``None`` when the folder is missing, refused or does not hold the notebook (NB-070:
    a baseline version's files are its release's, never the repository's). Raises
    :class:`ShippedUnreadableError` only for the notebook's own unreadable file: another
    notebook's never fails this one (AN-087)."""
    folder_dir = baseline_dir / capability.value
    if baseline_dir.is_symlink() or folder_dir.is_symlink() or not folder_dir.is_dir():
        return None
    try:
        folder = read_capability_directory(folder_dir, report_unreadable=True)
    except FolderUnreadableError as error:
        raise ShippedUnreadableError(error.unavailable[0].path) from None
    except NotebookRefusedError:
        return None
    unreadable = folder.unreadable(stem)
    if unreadable is not None:
        raise ShippedUnreadableError(unreadable.path)
    return snapshot_of("baseline", {capability: dict(folder.files)}).notebook(capability, stem)


async def _proposed_before(session: AsyncSession, digest: str) -> bool:
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        found = await session.scalar(
            select(db.OutboxEvent.id)
            .where(
                db.OutboxEvent.event_type == AUDIT_NOTEBOOK_UPGRADE_PROPOSED,
                db.OutboxEvent.payload["setSha256"].astext == digest,
            )
            .limit(1)
        )
    finally:
        await savepoint.rollback()
    return found is not None


async def ensure_baseline(
    session: AsyncSession, now: datetime, baseline_dir: Path
) -> BaselineResult:
    """Activate (fresh database) or propose (PROD connector versions) every shipped request
    notebook that was never registered. Fail closed: a notebook that does not compile, is
    refused by the folder rules or the lint, or whose source is homed twice, is neither."""
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": BASELINE_LOCK})
    found = shipped(baseline_dir)
    result = BaselineResult()
    if found is None:
        return result
    proposals: list[JsonValue] = []
    for notebook_id, at in sorted(found.notebooks.items()):
        if at.kind not in REQUEST_KINDS or not at.registrable or at.compilation is None:
            continue
        compiled = at.compilation.compilation
        connector_id = storage_id(at.capability, at.stem)
        if compiled is None or connector_id is None:
            continue
        registered_before = await connector_store.last_number(session, connector_id) > 0
        if registered_before:
            continue
        source = at.source_id
        legacy = await legacy_prod(session, source)
        if legacy is not None:
            result.proposed.append(notebook_id)
            proposals.append(
                {
                    "notebookId": notebook_id,
                    "sourceId": source,
                    "legacyVersion": legacy.version,
                    "notebookSha256": at.sha256,
                    "compiledSha256": compiled.sha256,
                }
            )
            continue
        number = await legacy_last_number(session, source) + 1
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=connector_id,
            version=number,
            origin=ConnectorVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=at.sha256,
            compiled=connector_store.stored(compiled.canonical_json),
            compiled_sha256=compiled.sha256,
            script_hashes=[],
            schema_version=compiled.compiled.schema_version,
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
        session.add_all(
            db.ConnectorCheck(
                version_id=row.id,
                kind=kind,
                passed=True,
                compiled_sha256=None if kind is ConnectorCheckKind.SCHEMA else compiled.sha256,
                failures=[],
                failure_count=0,
                checked_at=now,
            )
            for kind in (
                ConnectorCheckKind.SCHEMA,
                ConnectorCheckKind.COMPILE,
                ConnectorCheckKind.KINDS,
                ConnectorCheckKind.GUARDRAILS,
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
        events.emit_step(
            session,
            None,
            AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
            events.AGGREGATE_VERSION,
            events.version_aggregate(notebook_id, number),
            {
                "notebookId": notebook_id,
                "kind": at.kind.value,
                "version": number,
                "origin": ConnectorVersionOrigin.BASELINE.value,
                "notebookSha256": at.sha256,
                "compiledSha256": compiled.sha256,
                "activationId": str(activation.id),
            },
        )
        await session.flush()
        result.activated.append(notebook_id)
    if proposals:
        digest = hashlib.sha256(json.dumps(proposals, sort_keys=True).encode()).hexdigest()
        if not await _proposed_before(session, digest):
            events.emit_step(
                session,
                None,
                AUDIT_NOTEBOOK_UPGRADE_PROPOSED,
                events.AGGREGATE_REPOSITORY,
                CAPABILITIES_FOLDER,
                {"proposed": proposals[:500], "setSha256": digest},
            )
            await session.flush()
    return result


STATE_KEY: Final = "notebook_baseline_hook"


def install_baseline(
    app: FastAPI,
    session_factory: Callable[[], AbstractAsyncContextManager[AsyncSession]],
    baseline_dir: Path,
) -> None:
    """Wrap the app's lifespan: the baseline once at start. A database that is not reachable
    yet only logs, so it never blocks the start; the next start tries again."""
    if getattr(app.state, STATE_KEY, False):
        return
    setattr(app.state, STATE_KEY, True)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        try:
            async with session_factory() as session, session.begin():
                done = await ensure_baseline(session, datetime.now(UTC), baseline_dir)
            if done.activated or done.proposed:
                log.info(
                    "notebook baseline",
                    activated=len(done.activated),
                    proposed=len(done.proposed),
                )
        except Exception as error:
            log.warning("notebook baseline not activated", error_type=type(error).__name__)
        async with previous(application):
            yield

    app.router.lifespan_context = lifespan


async def break_glass(
    session: AsyncSession,
    *,
    notebook: str,
    number: int,
    reason: str,
    operator: str,
    now: datetime,
) -> connector_activation.BreakGlassResult:
    """Re-activate version ``number`` of a request notebook (``<capability>/<stem>``) that
    was in PROD before: CN-020's break-glass on the notebook's chain, unchanged."""
    capability_name, _, stem = notebook.partition("/")
    try:
        capability = Capability(capability_name)
    except ValueError:
        raise ActivationError("unknown_notebook") from None
    connector_id = storage_id(capability, stem)
    kind = kind_of_stem(stem)
    if connector_id is None or kind is None:
        raise ActivationError("unknown_notebook")
    if kind not in REQUEST_KINDS:
        raise ActivationError("flow_kind")
    try:
        return await connector_activation.break_glass(
            session,
            connector_id=connector_id,
            number=number,
            reason=reason,
            operator=operator,
            now=now,
        )
    except connector_activation.ActivationError as error:
        raise ActivationError(error.reason) from None


async def break_glass_stop(
    session: AsyncSession,
    *,
    capability: Capability,
    source_id: str,
    reason: str,
    operator: str,
    now: datetime,
) -> connector_activation.BreakGlassResult:
    """Stop every request of a source at once (K18) without a person signed in. A refusal of
    the route's own check becomes its reason code, never a value."""
    why = reason.strip()[:2000]
    if not why:
        raise ActivationError("reason_required")
    try:
        version = await sources.target(session, capability, source_id)
    except ApiError as error:
        raise ActivationError(str(error.details.get("reason", "not_found"))) from None
    if await connector_store.open_stop(session, source_id) is not None:
        raise ActivationError("already_stopped")
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=source_id,
        version_id=version.id,
        kind=ConnectorActivationKind.STOP,
        activated_by=BREAK_GLASS_ACTOR,
        activated_at=now,
        reason=why,
    )
    session.add(activation)
    await session.flush()
    events.emit_step(
        session,
        operator[:64],
        AUDIT_BREAK_GLASS,
        events.AGGREGATE_SOURCE,
        f"{capability.value}/{source_id}",
        {
            "sourceId": source_id,
            "capability": capability.value,
            "activation": ConnectorActivationKind.STOP.value,
            "activationId": str(activation.id),
            "stoppedVersion": version.version,
            "stoppedConnectorId": version.connector_id,
            "reason": why,
            "tool": "vs-notebooks",
            "bannerPending": True,
        },
    )
    await session.flush()
    return connector_activation.BreakGlassResult(
        source_id,
        ConnectorActivationKind.STOP,
        version.version,
        None,
        str(activation.id),
        version.compiled_sha256 or "",
    )


@dataclass
class Report:
    passed: bool = True
    lines: list[dict[str, JsonValue]] = field(default_factory=list)

    def add(self, check: str, ok: bool, **details: JsonValue) -> None:
        self.passed = self.passed and ok
        self.lines.append({"check": check, "passed": ok, **details})


async def check_prod(
    session: AsyncSession, repository: ContentRepository | None, baseline_dir: Path
) -> Report:
    """``vs-notebooks check``: every PROD request notebook against this release's code. A
    notebook that would no longer compile blocks the upgrade instead of failing at start. A
    notebook never promoted runs nothing and is skipped."""
    report = Report()
    released = shipped(baseline_dir)
    unreadable = () if released is None else released.unavailable
    for entry in unreadable:
        report.add(f"{entry.path}:readable", False, reason=entry.reason.value, path=entry.path)
    for connector_id in await notebook_connector_ids(session):
        parsed = parse_storage_id(connector_id)
        if parsed is None:  # pragma: no cover - filtered by notebook_connector_ids
            continue
        capability, stem = parsed
        name = f"{capability.value}/{stem}"
        prod = await connector_store.prod_row(session, connector_id)
        if prod is None:
            continue
        kind = _kind(stem)
        source = _source(prod)
        if not connector_store.compiled_ok(prod) or prod.compiled_sha256 is None:
            report.add(f"{name}:hash", False, version=prod.version, reason="hash_mismatch")
            continue
        report.add(
            f"{name}:kinds-and-guardrails",
            facts.passes_today(prod, kind, source),
            version=prod.version,
        )
        if prod.commit_sha is None:
            at = None if released is None else released.notebook(capability, stem)
        elif repository is None:
            continue
        else:
            try:
                snapshot = await asyncio.to_thread(_read, repository, prod.commit_sha)
            except RepositoryError:
                report.add(f"{name}:recompile", False, reason="repository_unavailable")
                continue
            at = snapshot.notebook(capability, stem)
        compiled = None if at is None or at.compilation is None else at.compilation.compilation
        mine = next((u for u in unreadable if _concerns(u, capability, stem)), None)
        if at is None and prod.commit_sha is None and mine is not None:
            report.add(f"{name}:recompile", False, version=prod.version, reason=mine.reason.value)
            continue
        if at is None or at.sha256 != prod.content_sha256 or compiled is None:
            report.add(f"{name}:recompile", False, version=prod.version, reason="hash_mismatch")
            continue
        report.add(
            f"{name}:recompile",
            compiled.sha256 == prod.compiled_sha256,
            version=prod.version,
            compiledSha256=compiled.sha256,
        )
    return report


def _read(repository: ContentRepository, commit: str) -> Snapshot:
    """A PROD version's commit: read as it is, before or after FT-012's move."""
    return read_snapshot(repository, commit, history=True)


def _kind(stem: str) -> NotebookKind:
    kind = kind_of_stem(stem)
    if kind is None:  # pragma: no cover - parse_storage_id checked it
        raise ActivationError("unknown_notebook")
    return kind


def _source(row: db.ConnectorVersion) -> str | None:
    compiled = connector_store.compiled_unchecked(row)
    return None if compiled is None else compiled.id


__all__ = [
    "BREAK_GLASS_ACTOR",
    "KNOTS",
    "ActivationError",
    "BaselineResult",
    "Report",
    "ShippedUnreadableError",
    "break_glass",
    "break_glass_stop",
    "check_prod",
    "ensure_baseline",
    "install_baseline",
    "shipped",
]
