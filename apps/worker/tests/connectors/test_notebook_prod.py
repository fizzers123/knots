"""``VIBESOAR_CONNECTOR_SOURCE=notebooks`` (NB-021): the PROD Bronze notebook versions of
the database (NB-015's ``<capability>--<stem>`` chains) load only after this process's
checks pass: the audit record of exactly that switch states the compiled hash, the stored
value verifies, the notebook file hashes to the version's content hash; a source stop
takes the source's kernels out of the catalog and its reads fail closed."""

import json
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.notebook import sha256
from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import Session

from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_BASELINE_ACTIVATED
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.rls import system_sessions
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import (
    NAMESPACES,
    RECORD_PENDING,
    NotebookConnector,
    NotebookRuntime,
    start_host,
)
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost

from .activation_support import baseline_files, compile_files
from .notebook_support import (
    app_rw,
    content_loader,
    fed_world,
    fresh_database,
    needs_sandbox,
    write_capabilities,
)
from .support import NOW

pytestmark = needs_sandbox

XDR: Final = "defender-xdr"
STORAGE: Final = "detection--bronze-defender-xdr"
KERNEL: Final = "intake:defender-xdr"


@pytest.fixture
def database() -> Iterator[str]:
    with fresh_database() as url:
        yield url


def _now(s: Session) -> datetime:
    found: datetime = s.execute(text("SELECT now()")).scalar_one()
    return found


def legacy(owner: Engine) -> uuid.UUID:
    """The source's connector definition in PROD (the row a source stop names)."""
    files = baseline_files(XDR)
    canonical, digest = compile_files(XDR, files)
    from vibesoar_worker.connectors.replay import content_sha256

    with Session(owner) as s:
        now = _now(s)
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=XDR,
            version=1,
            origin=ConnectorVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=content_sha256(XDR, files),
            compiled=json.loads(canonical),
            compiled_sha256=digest,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.IN_PROD,
            author_id="knots",
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        s.add(row)
        s.commit()
        return row.id


def notebook_version(owner: Engine, root: Path, *, record: bool, tamper: bool = False) -> None:
    """The notebook as NB-015's baseline activates it: version, activation, its record."""
    folder = read_capability_directory(root / "detection")
    compiled = folder.compile(namespaces=NAMESPACES).notebooks["bronze-defender-xdr"]
    assert compiled.compilation is not None
    data = folder.notebook("bronze-defender-xdr")
    with Session(owner) as s:
        now = _now(s)
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=STORAGE,
            version=2,
            origin=ConnectorVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=sha256(data + (b" " if tamper else b"")),
            compiled=json.loads(compiled.compilation.canonical_json),
            compiled_sha256=compiled.compilation.sha256,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.IN_PROD,
            author_id="knots",
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        s.add(row)
        s.flush()
        activation = uuid.uuid4()
        s.add(
            db.ConnectorActivation(
                id=activation,
                connector_id=STORAGE,
                version_id=row.id,
                kind=ConnectorActivationKind.BASELINE,
                activated_by="knots",
                activated_at=now,
            )
        )
        s.add(
            db.OutboxEvent(
                event_type=AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
                aggregate_type="notebook_version",
                aggregate_id="detection/bronze-defender-xdr:2",
                actor_id="knots",
                payload={
                    "notebookId": "detection/bronze-defender-xdr",
                    "kind": "bronze_intake",
                    "version": 2,
                    "origin": "baseline",
                    "notebookSha256": sha256(data),
                    "compiledSha256": compiled.compilation.sha256,
                    "activationId": str(activation),
                },
            )
        )
        s.flush()
        if record:
            append_all(s, role=None)
        s.commit()


def chain(owner: Engine) -> None:
    with Session(owner) as s:
        append_all(s, role=None)
        s.commit()


def stop(owner: Engine, version_id: uuid.UUID) -> None:
    with Session(owner) as s:
        s.add(
            db.ConnectorActivation(
                id=uuid.uuid4(),
                connector_id=XDR,
                version_id=version_id,
                kind=ConnectorActivationKind.STOP,
                activated_by="admin1",
                activated_at=_now(s),
                reason="Stop the source for the test (fictional)",
            )
        )
        s.commit()


def runtime_on(
    engine: AsyncEngine, root: Path, brokers: connectors.ConnectorLoader
) -> NotebookRuntime:
    sessions = system_sessions(engine)

    async def host(runtime: NotebookRuntime) -> KernelHost:
        return await start_host(runtime, None)

    return NotebookRuntime(
        mode="prod",
        brokers=brokers.notebook_broker,
        sink=lambda: BronzeSealWriter(
            sessions, item_id=signal_id, settings=BronzeSettings(enabled=True)
        ),
        host=host,
        notebooks_dir=root,
        sessions=sessions,
    )


async def test_a_prod_notebook_loads_after_its_record_and_reads_through_its_kernel(
    tmp_path: Path, secrets_file: Path, database: str
) -> None:
    """Before its record is chained the notebook is not refused, only not yet verifiable."""
    root = write_capabilities(tmp_path / "capabilities", [XDR])
    owner = sync_engine(database)
    engine = app_rw(database)
    world = fed_world(secrets_file, tmp_path)
    loader = content_loader(secrets_file, world.transport)
    runtime = runtime_on(engine, root, loader)
    try:
        legacy_id = legacy(owner)
        notebook_version(owner, root, record=False)
        await runtime.refresh()
        assert KERNEL not in runtime.loaded
        assert runtime.refused[KERNEL] == RECORD_PENDING
        chain(owner)
        await runtime.refresh()
        assert runtime.loaded[KERNEL].version == 2
        assert [s.kernel_id for s in await runtime.kernels()] == [KERNEL]

        at = NOW - timedelta(minutes=20)
        world.sources.get(XDR).publish(
            "alert",
            {"id": "da-prod-1", "title": "Credential stealer", "severity": "high"},
            at=at,
            event_id="prod-1",
        )
        base = loader.sources()[connectors.SOURCE_ORDER.index(XDR)]
        source = NotebookConnector(runtime, base, XDR, base_compiled=lambda: None)
        events = await source.fetch_events(NOW - timedelta(hours=1))
        assert [e.id for e in events] == ["prod-1"]

        stop(owner, legacy_id)
        await runtime.refresh()
        assert runtime.stopped == {XDR}
        assert await runtime.kernels() == []
        with pytest.raises(connectors.ConnectorNotLoadedError, match="connector_stopped"):
            await source.fetch_events(NOW - timedelta(hours=1))
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()


async def test_a_notebook_file_that_does_not_hash_to_its_version_is_refused(
    tmp_path: Path, secrets_file: Path, database: str
) -> None:
    root = write_capabilities(tmp_path / "capabilities", [XDR])
    owner = sync_engine(database)
    engine = app_rw(database)
    world = fed_world(secrets_file, tmp_path)
    runtime = runtime_on(engine, root, content_loader(secrets_file, world.transport))
    try:
        notebook_version(owner, root, record=True, tamper=True)
        await runtime.refresh()
        assert KERNEL not in runtime.loaded
        assert runtime.refused[KERNEL] == "hash_mismatch"
        assert await runtime.kernels() == []
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()
