"""``VIBESOAR_CONNECTOR_SOURCE=notebooks``: an action executes through the PROD version of
its Act notebook (NB-050, ADR 0021 ND9). The version loads only after this process's
checks (the audit record of its switch, the stored value, the notebook file, a script
form's code hash); a script form runs in the action sandbox; no Act notebook in PROD means
the base connector executes as before; a PROD version that does not load is unavailable.
A ``testing`` run and a canary only send dry runs. Synthetic data only."""

import json
import uuid
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Final

import pytest
from knots.notebook import sha256
from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import Session

from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import Connector
from vibesoar_connector_sdk.broker import BrokerRefusedError, run_marks
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import ConnectorImplementation
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_BASELINE_ACTIVATED
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.rls import system_sessions
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import (
    RECORD_PENDING,
    NotebookConnector,
    NotebookRuntime,
    act_of_stem,
    start_host,
)
from vibesoar_worker.connectors.versions import ExecutionRecord, recording_execution
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost

from .notebook_support import ROOT, app_rw, content_loader, fresh_database, needs_sandbox
from .support import Recorder
from .test_scripts_act_notebooks import (
    LOOK_UP_THEN_ISOLATE,
    NOT_UNIQUE_TEST,
    NOTEBOOK_TEST,
    STEM,
    compilation_of,
    notebook,
)

pytestmark = needs_sandbox

SOURCE: Final = "defender-endpoint"
STORAGE: Final = f"detection--{STEM}"
SHIPPED: Final = ROOT / "capabilities" / "detection"
LAPTOP: Final = "device:laptop-zh-0412"
ISOLATE: Final = IsolateParams(
    device_ids=[LAPTOP], isolation_type="Full", comment="SEC-INC-48213: contain"
)


@pytest.fixture
def database() -> Iterator[str]:
    with fresh_database() as url:
        yield url


def _now(s: Session) -> datetime:
    found: datetime = s.execute(text("SELECT now()")).scalar_one()
    return found


def act_version(
    owner: Engine,
    data: bytes,
    canonical: bytes,
    digest: str,
    *,
    version: int = 2,
    record: bool = True,
    tamper: bool = False,
    status: ConnectorVersionStatus = ConnectorVersionStatus.IN_PROD,
) -> None:
    """An Act notebook version as NB-015's baseline activates it: version, switch, record."""
    with Session(owner) as s:
        now = _now(s)
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=STORAGE,
            version=version,
            origin=ConnectorVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256=sha256(data + (b" " if tamper else b"")),
            compiled=json.loads(canonical),
            compiled_sha256=digest,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=False,
            owner_approval_required=False,
            status=status,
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
                aggregate_id=f"detection/{STEM}:{version}",
                actor_id="knots",
                payload={
                    "notebookId": f"detection/{STEM}",
                    "kind": "act",
                    "version": version,
                    "origin": "baseline",
                    "notebookSha256": sha256(data),
                    "compiledSha256": digest,
                    "activationId": str(activation),
                },
            )
        )
        s.flush()
        if record:
            append_all(s, role=None)
        s.commit()


def runtime_on(
    engine: AsyncEngine, root: Path, loader: connectors.ConnectorLoader
) -> NotebookRuntime:
    sessions = system_sessions(engine)

    async def host(runtime: NotebookRuntime) -> KernelHost:
        return await start_host(runtime, None)

    return NotebookRuntime(
        mode="prod",
        brokers=loader.notebook_broker,
        sink=lambda: BronzeSealWriter(
            sessions, item_id=signal_id, settings=BronzeSettings(enabled=True)
        ),
        host=host,
        notebooks_dir=root,
        sessions=sessions,
    )


def base_of(loader: connectors.ConnectorLoader) -> Connector:
    """Today's connector of the source (``connectors/defender-endpoint``)."""
    return loader.suite()[list(connectors.SUITE_IDS).index(SOURCE)]


def v2(tmp_path: Path) -> tuple[Path, bytes, bytes, str]:
    """A capability folder whose isolate notebook is a look-up-then-isolate v2."""
    data = notebook(LOOK_UP_THEN_ISOLATE)
    found = compilation_of(tmp_path / "compile", data, NOTEBOOK_TEST + NOT_UNIQUE_TEST)
    assert found.compilation is not None
    root = tmp_path / "capabilities"
    (root / "detection").mkdir(parents=True)
    (root / "detection" / file_of(STEM)).parent.mkdir(parents=True, exist_ok=True)
    (root / "detection" / file_of(STEM)).write_bytes(data)
    return root, data, found.compilation.canonical_json, found.compilation.sha256


def v1(tmp_path: Path) -> tuple[Path, bytes, bytes, str]:
    """The shipped version 1 (declarative) isolate notebook."""
    data = (SHIPPED / file_of(STEM)).read_bytes()
    found = compilation_of(tmp_path / "compile", data)
    assert found.compilation is not None
    root = tmp_path / "capabilities"
    (root / "detection").mkdir(parents=True)
    (root / "detection" / file_of(STEM)).parent.mkdir(parents=True, exist_ok=True)
    (root / "detection" / file_of(STEM)).write_bytes(data)
    return root, data, found.compilation.canonical_json, found.compilation.sha256


def test_the_action_of_an_act_stem() -> None:
    assert act_of_stem(STEM) == (SOURCE, "endpoint.isolate")
    assert act_of_stem("act-defender-endpoint-endpoint-release-isolation") == (
        SOURCE,
        "endpoint.release_isolation",
    )
    assert act_of_stem("act-active-directory-directory-add-group-member") == (
        "active-directory",
        "directory.add_group_member",
    )
    assert act_of_stem("bronze-defender-endpoint") is None
    assert act_of_stem("act-defender-endpoint-endpoint-nothing") is None


async def test_a_promoted_script_form_executes_its_script(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """Nothing falls back while the PROD version is not verifiable."""
    root, data, canonical, digest = v2(tmp_path)
    owner, engine = sync_engine(database), app_rw(database)
    loader = content_loader(secrets_file, world)
    runtime = runtime_on(engine, root, loader)
    try:
        act_version(owner, data, canonical, digest, record=False)
        connector = NotebookConnector(runtime, base_of(loader), SOURCE, base_compiled=lambda: None)
        with pytest.raises(connectors.ConnectorNotLoadedError, match=RECORD_PENDING):
            await connector.execute("endpoint.isolate", ISOLATE, dry_run=True, idempotency_key="k")
        assert world.seen == []
        with Session(owner) as s:
            append_all(s, role=None)
            s.commit()
        await runtime.refresh()
        act = runtime.act(SOURCE, "endpoint.isolate")
        assert not isinstance(act, str)
        assert act is not None
        assert act.script_form
        assert act.version == 2
        record = ExecutionRecord()
        with recording_execution(record):
            result = await connector.execute(
                "endpoint.isolate", ISOLATE, dry_run=False, idempotency_key="nb050-run"
            )
        assert result.targets == [LAPTOP]
        assert result.message == "isolated"
        assert [(w.method, w.path.rsplit("/", 1)[-1]) for w in world.seen] == [
            ("GET", "machines"),
            ("POST", "isolate"),
        ]
        assert record.executed is not None
        assert record.executed.implementation is ConnectorImplementation.SCRIPT
        assert (record.executed.version.connector_id, record.executed.version.version) == (
            STORAGE,
            2,
        )
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()


@pytest.mark.parametrize("form", ["declarative", "script"])
async def test_a_testing_run_and_a_canary_only_send_dry_runs(
    form: str, tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    root, data, canonical, digest = v1(tmp_path) if form == "declarative" else v2(tmp_path)
    owner, engine = sync_engine(database), app_rw(database)
    loader = content_loader(secrets_file, world)
    runtime = runtime_on(engine, root, loader)
    try:
        act_version(owner, data, canonical, digest)
        connector = NotebookConnector(runtime, base_of(loader), SOURCE, base_compiled=lambda: None)
        with run_marks(testing=True), pytest.raises(BrokerRefusedError) as refused:
            await connector.execute(
                "endpoint.isolate", ISOLATE, dry_run=False, idempotency_key="nb050-t"
            )
        assert refused.value.code.value == "testing_dry_run_only"
        assert [w for w in world.seen if w.method != "GET"] == []
        with run_marks(testing=True):
            canary = await connector.execute(
                "endpoint.isolate", ISOLATE, dry_run=True, idempotency_key="nb050-canary"
            )
        assert canary.dry_run is True
        v1_native_dry_run = "/mde/api/actions/endpoint.isolate"
        assert [w.path for w in world.seen if w.method != "GET"] == (
            [v1_native_dry_run] if form == "declarative" else []
        )
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()


async def test_a_hash_mismatch_is_refused_and_never_falls_back(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    root, data, canonical, digest = v2(tmp_path)
    owner, engine = sync_engine(database), app_rw(database)
    loader = content_loader(secrets_file, world)
    runtime = runtime_on(engine, root, loader)
    try:
        act_version(owner, data, canonical, digest, tamper=True)
        await runtime.refresh()
        assert runtime.act(SOURCE, "endpoint.isolate") == "hash_mismatch"
        connector = NotebookConnector(runtime, base_of(loader), SOURCE, base_compiled=lambda: None)
        with pytest.raises(connectors.ConnectorNotLoadedError, match="hash_mismatch"):
            await connector.execute("endpoint.isolate", ISOLATE, dry_run=False, idempotency_key="k")
        assert world.seen == []
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()


async def test_a_changed_script_is_refused(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """The notebook file hashes to its version, but its code is not the compiled script."""
    root, data, canonical, _digest = v2(tmp_path)
    changed = notebook(LOOK_UP_THEN_ISOLATE + "x = 1\n")
    (root / "detection" / file_of(STEM)).parent.mkdir(parents=True, exist_ok=True)
    (root / "detection" / file_of(STEM)).write_bytes(changed)
    other = json.loads(canonical)
    owner, engine = sync_engine(database), app_rw(database)
    loader = content_loader(secrets_file, world)
    runtime = runtime_on(engine, root, loader)
    try:
        found = compilation_of(tmp_path / "again", data, NOTEBOOK_TEST + NOT_UNIQUE_TEST)
        assert found.compilation is not None
        act_version(owner, changed, json.dumps(other).encode(), found.compilation.sha256)
        await runtime.refresh()
        assert runtime.act(SOURCE, "endpoint.isolate") == "hash_mismatch"
        assert world.seen == []
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()


async def test_without_an_act_notebook_in_prod_the_base_connector_executes(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """The base connector sends today's request; an Act version that left PROD sends
    today's request again, and the notebooks-baseline runtime is unchanged."""
    root, data, canonical, digest = v2(tmp_path)
    owner, engine = sync_engine(database), app_rw(database)
    loader = content_loader(secrets_file, world)
    runtime = runtime_on(engine, root, loader)
    native = ("POST", "/mde/api/actions/endpoint.isolate")
    try:
        connector = NotebookConnector(runtime, base_of(loader), SOURCE, base_compiled=lambda: None)
        await connector.execute("endpoint.isolate", ISOLATE, dry_run=True, idempotency_key="b1")
        assert runtime.act(SOURCE, "endpoint.isolate") is None
        assert [(w.method, w.path) for w in world.seen] == [native]

        act_version(owner, data, canonical, digest)
        await runtime.refresh()
        assert runtime.act(SOURCE, "endpoint.isolate") is not None
        with Session(owner) as s:
            s.execute(
                text("UPDATE connector_versions SET status = 'retired' WHERE connector_id = :c"),
                {"c": STORAGE},
            )
            s.commit()
        await runtime.refresh()
        assert runtime.act(SOURCE, "endpoint.isolate") is None
        await connector.execute("endpoint.isolate", ISOLATE, dry_run=True, idempotency_key="b2")
        assert [(w.method, w.path) for w in world.seen] == [native, native]

        baseline = NotebookRuntime(
            mode="baseline",
            brokers=loader.notebook_broker,
            sink=lambda: BronzeSealWriter(
                system_sessions(engine), item_id=signal_id, settings=BronzeSettings()
            ),
            host=lambda found: start_host(found, None),
            notebooks_dir=SHIPPED.parent,
        )
        assert baseline.act(SOURCE, "endpoint.isolate") is None
    finally:
        await runtime.aclose()
        await engine.dispose()
        owner.dispose()
