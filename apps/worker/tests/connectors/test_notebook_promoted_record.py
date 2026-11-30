"""NB-025: a Bronze notebook promoted through the gate (``notebook.promoted_to_prod``)
loads from the record of its switch once that record names the compiled hash, as NB-015's
promotion writes it now; a record without the hash leaves the notebook pending and never
loads it (the source stays without a connector, as slot 3 showed before the fix)."""

import json
import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
from knots.notebook import sha256
from sqlalchemy import Engine
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import Session

from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_PROMOTED_TO_PROD
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.rls import system_sessions
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import (
    NAMESPACES,
    RECORD_PENDING,
    NotebookRuntime,
    start_host,
)
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost

from .notebook_support import (
    app_rw,
    content_loader,
    fed_world,
    fresh_database,
    needs_sandbox,
    write_capabilities,
)
from .test_notebook_prod import _now, chain, legacy

pytestmark = needs_sandbox

XDR: Final = "defender-xdr"
STORAGE: Final = "detection--bronze-defender-xdr"
KERNEL: Final = "intake:defender-xdr"


@pytest.fixture
def database() -> Iterator[str]:
    with fresh_database() as url:
        yield url


def committed(root: Path, repository: Path) -> str:
    """``capabilities/`` committed by the release (knots@privatbank.example, fictional)."""
    repository.mkdir()
    shutil.copytree(root, repository / "capabilities")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repository),
        "GIT_AUTHOR_NAME": "KNOTS",
        "GIT_AUTHOR_EMAIL": "knots@privatbank.example",
        "GIT_COMMITTER_NAME": "KNOTS",
        "GIT_COMMITTER_EMAIL": "knots@privatbank.example",
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    def git(*args: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(repository), *args],  # noqa: S607 - git from the test runner's PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-q", "-m", "KNOTS release: the Bronze notebooks (fictional)")
    return git("rev-parse", "HEAD")


def runtime_on(
    engine: AsyncEngine, root: Path, repository: Path, brokers: connectors.ConnectorLoader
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
        repository=repository,
    )


def promoted_version(
    owner: Engine, root: Path, commit: str, legacy_id: uuid.UUID, *, with_hash: bool
) -> None:
    """Version 2 promoted by admin2 from the source's connector definition (ND13), with
    the record NB-015's promotion writes (its payload's ids and hashes), through the life
    cycle the database allows: deployed by admin1, promoted by admin2."""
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
            origin=ConnectorVersionOrigin.UPGRADE,
            commit_sha=commit,
            content_sha256=sha256(data),
            compiled=json.loads(compiled.compilation.canonical_json),
            compiled_sha256=compiled.compilation.sha256,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=ConnectorVersionStatus.VALIDATED,
            author_id="knots",
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        s.add(row)
        s.flush()
        row.status, row.deployed_by, row.deployed_at = ConnectorVersionStatus.IN_TEST, "admin1", now
        row.justification = "Bronze on notebooks, CHG-48300 (fictional)."
        s.flush()
        row.status, row.promoted_by, row.promoted_at = ConnectorVersionStatus.IN_PROD, "admin2", now
        s.flush()
        activation = uuid.uuid4()
        s.add(
            db.ConnectorActivation(
                id=activation,
                connector_id=STORAGE,
                version_id=row.id,
                from_version_id=legacy_id,
                kind=ConnectorActivationKind.PROMOTE,
                activated_by="admin2",
                activated_at=now,
                reason="Shadow reviewed, CHG-48300 (fictional).",
            )
        )
        payload: dict[str, object] = {
            "notebookId": "detection/bronze-defender-xdr",
            "kind": "bronze_intake",
            "version": 2,
            "commitSha": row.commit_sha,
            "notebookSha256": sha256(data),
            "author": "knots",
            "activationId": str(activation),
        }
        if with_hash:
            payload["compiledSha256"] = compiled.compilation.sha256
        s.add(
            db.OutboxEvent(
                event_type=AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
                aggregate_type="notebook_version",
                aggregate_id="detection/bronze-defender-xdr:2",
                actor_id="admin2",
                payload=payload,
            )
        )
        s.commit()
    chain(owner)


@pytest.mark.parametrize("with_hash", [True, False])
async def test_a_promoted_notebook_loads_only_from_a_record_with_its_hash(
    tmp_path: Path, secrets_file: Path, database: str, *, with_hash: bool
) -> None:
    root = write_capabilities(tmp_path / "capabilities", [XDR])
    owner = sync_engine(database)
    engine = app_rw(database)
    world = fed_world(secrets_file, tmp_path)
    loader = content_loader(secrets_file, world.transport)
    repository = tmp_path / "content"
    commit = committed(root, repository)
    runtime = runtime_on(engine, root, repository, loader)
    try:
        promoted_version(owner, root, commit, legacy(owner), with_hash=with_hash)
        await runtime.refresh()
        if with_hash:
            assert runtime.loaded[KERNEL].version == 2
            assert [s.kernel_id for s in await runtime.kernels()] == [KERNEL]
        else:
            assert KERNEL not in runtime.loaded
            assert runtime.refused[KERNEL] == RECORD_PENDING
            assert await runtime.kernels() == []
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()
