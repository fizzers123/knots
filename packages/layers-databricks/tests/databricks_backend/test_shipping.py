"""Shipping and reconciliation through the worker's own tasks (``ship_once``,
``reconcile_once``, LY-022) with the Databricks backend loaded, against the model."""

import gzip
import json
import re
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select

from vibesoar_contracts.layers import AUDIT_RECONCILIATION_MISMATCH
from vibesoar_db.models import BronzeEvent, LayerShipment, OutboxEvent
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.backend import Window
from vibesoar_layers.bronze import BronzeIntegrityError, IntegrityCheck, hour_of
from vibesoar_layers.export import EXPORT_FIELDS
from vibesoar_layers_databricks.adapter import DatabricksAdapter
from vibesoar_layers_databricks.backend import DatabricksBackend
from vibesoar_layers_databricks.transport import Recorder
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld
from vibesoar_worker.layers.loader import LoadState
from vibesoar_worker.layers.shipping import reconcile_once, ship_once, unshipped

from .conftest import Sessions, make_adapter
from .rows import items, record, seal

FILE_NAME = re.compile(r"^[0-9a-f-]{36}-[0-9a-f-]{36}-[0-9a-f]{64}\.ndjson\.gz$")


def loaded(adapter: DatabricksAdapter, sessions: Sessions) -> LoadState:
    return LoadState(adapter=adapter, backend=adapter.backend(sessions))


async def shipments(sessions: Sessions) -> list[LayerShipment]:
    async with sessions() as session, session.begin():
        return list(await session.scalars(select(LayerShipment).order_by(LayerShipment.first_id)))


async def test_ship_uploads_gzipped_ndjson_and_records_the_file(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    at = datetime.now(UTC) - timedelta(minutes=30)
    batch = items("sentinel", at, 5)
    await record(sessions, batch)
    outcome = await ship_once(sessions, loaded(adapter, sessions))
    assert (outcome.rows, outcome.failed, outcome.refused) == (5, 0, 0)
    assert await unshipped(sessions, adapter.classification_cap) == 0
    [shipment] = await shipments(sessions)
    assert FILE_NAME.fullmatch(shipment.file_name)
    assert (shipment.backend_id, shipment.source_id, shipment.rows) == ("databricks", "sentinel", 5)
    [landed] = lakehouse.files()
    assert landed.path == ("sentinel", hour_of(at).date().isoformat(), shipment.file_name)
    lines = [json.loads(line) for line in gzip.decompress(landed.data).splitlines()]
    assert [set(line) for line in lines] == [set(EXPORT_FIELDS)] * 5
    assert landed.data[:2] == b"\x1f\x8b"
    lakehouse.run_ingest()
    assert {e.id for e in lakehouse.events()} == {str(i.id) for i in batch}
    again_with_rows_marked_and_file_recorded = await ship_once(sessions, loaded(adapter, sessions))
    assert again_with_rows_marked_and_file_recorded.rows == 0
    assert len(lakehouse.files()) == 1


async def test_a_cid_row_is_refused_before_any_request(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    """``dlp-gateway`` has the ceiling ``cid`` (LAYERS L6). Its rows are never selected: cid
    never waits in the spool (LG8)."""
    at = datetime.now(UTC) - timedelta(minutes=30)
    await record(sessions, items("dlp-gateway", at, 3))
    recorder = Recorder()
    backend = DatabricksBackend(sessions, adapter.client(recorder), adapter.settings)
    state = LoadState(adapter=adapter, backend=backend)
    outcome = await ship_once(sessions, state)
    assert outcome.rows == 0
    assert recorder.calls == []
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        events = list(await session.scalars(select(BronzeEvent)))
    from vibesoar_worker.layers.shipping import _row as ship_task_row

    report = await backend.ship([ship_task_row(e) for e in events])
    assert (report.refused, report.rows, report.files) == (3, 0, 0)
    assert recorder.calls == []
    assert lakehouse.files() == []


async def test_files_are_cut_at_the_size_limit(
    lakehouse: LakehouseWorld, sessions: Sessions
) -> None:
    adapter = make_adapter(lakehouse, max_file_bytes=1024 * 1024)
    at = datetime.now(UTC) - timedelta(minutes=30)
    await record(sessions, items("sentinel", at, 40, padding=40_000))
    outcome = await ship_once(sessions, loaded(adapter, sessions))
    assert outcome.rows == 40
    files = lakehouse.files()
    assert len(files) >= 2
    assert all(len(gzip.decompress(f.data)) <= 1024 * 1024 for f in files)
    lakehouse.run_ingest()
    assert len(lakehouse.events()) == 40


class FailSecondUpload(httpx.AsyncBaseTransport):
    """The second file's upload (and its retries) answers 503."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.paths: list[str] = []
        self.failing = True

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method == "PUT" and self.failing:
            if request.url.path not in self.paths:
                self.paths.append(request.url.path)
            if self.paths.index(request.url.path) == 1:
                return httpx.Response(503, json={"error_code": "TEMPORARILY_UNAVAILABLE"})
        return await self.inner.handle_async_request(request)


async def test_a_retry_after_a_partial_failure_ships_nothing_twice(
    lakehouse: LakehouseWorld, sessions: Sessions
) -> None:
    """More rows of the first hour arrive before the retry: they go into a new file, and the
    rows of the landed file never into a second one."""
    flaky = FailSecondUpload(lakehouse.transport)
    adapter = make_adapter(lakehouse)
    adapter = type(adapter)(
        adapter.settings,
        secrets=lakehouse.secrets,
        egress=adapter._egress,
        transport=flaky,
        token_transport=lakehouse.transport,
    )
    early = hour_of(datetime.now(UTC)) - timedelta(hours=2)
    late = early + timedelta(hours=1)
    first_file = items("sentinel", early + timedelta(minutes=5), 3)
    await record(sessions, first_file)
    second_file = items("sentinel", late + timedelta(minutes=5), 3)
    await record(sessions, second_file)
    failed = await ship_once(sessions, loaded(adapter, sessions))
    assert (failed.rows, failed.failed) == (0, 1)
    still_in_the_spool = await unshipped(sessions, adapter.classification_cap)
    assert still_in_the_spool == 6
    first_file_landed = await shipments(sessions)
    assert len(first_file_landed) == 1
    more_of_the_first_hour_for_a_new_file = items("sentinel", early + timedelta(minutes=10), 2)
    await record(sessions, more_of_the_first_hour_for_a_new_file)
    flaky.failing = False
    done = await ship_once(sessions, loaded(adapter, sessions))
    assert done.rows == 8
    lakehouse.run_ingest()
    ids = [e.id for e in lakehouse.events()]
    assert len(ids) == len(set(ids)) == 8


async def test_with_the_lakehouse_down_the_spool_grows_and_nothing_is_lost(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    at = datetime.now(UTC) - timedelta(minutes=30)
    with lakehouse.outage():
        recorded_without_asking_the_backend = items("sentinel", at, 4)
        await record(sessions, recorded_without_asking_the_backend)
        failed = await ship_once(sessions, loaded(adapter, sessions))
        await record(sessions, items("sentinel", at + timedelta(minutes=1), 4))
    assert failed.failed == 1
    assert await unshipped(sessions, adapter.classification_cap) == 8
    done = await ship_once(sessions, loaded(adapter, sessions))
    assert done.rows == 8
    assert await unshipped(sessions, adapter.classification_cap) == 0


async def test_reconciliation_is_clean_and_catches_the_altered_row(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    """``hour`` is the one ``reconcile_once`` compares; the altered row is the shared LY-030
    fault. The audit event names hours, not rows,
    and a replay through the backend stops at the altered hour (LG5)."""
    now = hour_of(datetime.now(UTC)) + timedelta(minutes=40)
    hour = hour_of(now) - timedelta(hours=2)
    await record(sessions, items("defender-xdr", hour + timedelta(minutes=5), 3))
    await seal(sessions, "defender-xdr", hour)
    state = loaded(adapter, sessions)
    assert (await ship_once(sessions, state)).rows == 3
    lakehouse.run_ingest()

    clean = await reconcile_once(sessions, state, now=now)
    assert (clean.matched, clean.mismatched, clean.failed) == (1, 0, 0)
    [shipment] = await shipments(sessions)
    assert shipment.reconciled_rows == 3

    altered = lakehouse.alter_one_row(source_id="defender-xdr")
    caught = await reconcile_once(sessions, state, now=now)
    assert (caught.matched, caught.mismatched) == (0, 1)
    async with sessions() as session, session.begin():
        event = await session.scalar(
            select(OutboxEvent).where(OutboxEvent.event_type == AUDIT_RECONCILIATION_MISMATCH)
        )
    assert event is not None
    assert event.payload["sealCount"] == event.payload["backendCount"] == 3
    assert event.payload["sealRootSha256"] != event.payload["backendRootSha256"]
    names_hours_not_rows = json.dumps(event.payload)
    assert altered.row_id not in names_hours_not_rows

    backend = state.backend
    assert backend is not None
    with pytest.raises(BronzeIntegrityError) as stopped:
        async for _batch in backend.read_batches(
            "defender-xdr", Window(hour, hour + timedelta(hours=1)), 10
        ):
            pass
    assert stopped.value.check is IntegrityCheck.SEAL_ROOT


async def test_read_batches_returns_what_was_shipped_with_its_hashes(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    hour = hour_of(datetime.now(UTC)) - timedelta(hours=3)
    first = items("defender-xdr", hour + timedelta(minutes=5), 2)
    second = items("defender-xdr", hour + timedelta(minutes=6), 3)
    await record(sessions, first)
    await record(sessions, second)
    await seal(sessions, "defender-xdr", hour)
    state = loaded(adapter, sessions)
    await ship_once(sessions, state)
    lakehouse.run_ingest()
    backend = state.backend
    assert backend is not None
    batches = [
        b
        async for b in backend.read_batches(
            "defender-xdr", Window(hour, hour + timedelta(hours=1)), 10
        )
    ]
    assert [len(b.rows) for b in batches] == [2, 3]
    assert {r.id for b in batches for r in b.rows} == {i.id for i in first + second}
    only_first = [
        b
        async for b in backend.read_batches(
            "defender-xdr", Window(hour, hour + timedelta(hours=1)), 1
        )
    ]
    assert [len(b.rows) for b in only_first] == [2]
    async with sessions() as session, session.begin():
        assert await session.scalar(select(func.count()).select_from(LayerShipment)) == 1
