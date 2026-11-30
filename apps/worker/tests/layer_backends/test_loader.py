"""The backend loader: loads the active external backend, fails closed when its adapter is
missing or differs from the activation, when the activation has no audit record of its own
or its report's signature does not verify (LY-040), waits while that record is still in the
outbox, polls at most every 5 s, and warns on ``/readyz``."""

import asyncio
import json

from sqlalchemy import text

from vibesoar_layers.conformance.adapters import BackendAdapter
from vibesoar_worker.health import HealthState, serve_health
from vibesoar_worker.layers import tasks
from vibesoar_worker.layers.loader import (
    NOTHING,
    POLL_SECONDS,
    UNAVAILABLE,
    BackendLoader,
    Unavailable,
)

from .conftest import OTHER_KEY, REPORT_KEY, Record, RecordingAdapter, Sessions, activate, chain


async def the_key() -> bytes | None:
    return REPORT_KEY


async def no_key() -> bytes | None:
    return None


def loader_with(
    sessions: Sessions, adapter: RecordingAdapter | None, *, key: bool = True
) -> BackendLoader:
    def find(backend_id: str) -> BackendAdapter | None:
        return adapter if adapter is not None and backend_id == "fakelake" else None

    return BackendLoader(sessions, adapters=find, report_key=the_key if key else no_key)


async def test_without_an_activation_nothing_is_loaded_and_nothing_warns(
    sessions: Sessions,
) -> None:
    loader = loader_with(sessions, RecordingAdapter())
    assert await loader.refresh() == NOTHING
    assert loader.warnings() == []


async def test_the_active_backend_is_loaded_and_a_deactivation_unloads_it(
    sessions: Sessions, owner: Sessions
) -> None:
    adapter = RecordingAdapter()
    await activate(owner, adapter)
    loader = loader_with(sessions, adapter)
    state = await loader.refresh()
    assert state.backend is adapter.backend_
    assert state.activation is not None
    assert state.activation.backend_id == "fakelake"
    assert loader.warnings() == []

    await activate(owner, adapter, kind="deactivate")
    assert (await loader.refresh(force=True)) == NOTHING
    assert loader.warnings() == []


async def test_a_missing_adapter_fails_closed(sessions: Sessions, owner: Sessions) -> None:
    await activate(owner, RecordingAdapter())
    loader = loader_with(sessions, None)
    state = await loader.refresh()
    assert (state.backend, state.unavailable) == (None, Unavailable.ADAPTER_MISSING)
    assert loader.warnings() == [UNAVAILABLE]


async def test_another_version_or_configuration_fails_closed(
    sessions: Sessions, owner: Sessions
) -> None:
    await activate(owner, RecordingAdapter())
    newer = loader_with(sessions, RecordingAdapter(version_="1.0.1"))
    assert (await newer.refresh()).unavailable is Unavailable.VERSION_MISMATCH
    assert newer.warnings() == [UNAVAILABLE]
    moved = loader_with(sessions, RecordingAdapter(instance="lakehouse-other"))
    state = await moved.refresh()
    assert (state.backend, state.unavailable) == (None, Unavailable.CONFIGURATION_MISMATCH)


async def test_an_activation_without_its_audit_record_is_not_loaded(
    sessions: Sessions, owner: Sessions
) -> None:
    """LY-040: a row ``app_rw`` wrote without the API has no ``layers.backend_activated``
    record naming it; it fails closed, also when an earlier activation has one (a real
    activation with its record, whose record names another row)."""
    adapter = RecordingAdapter()
    await activate(owner, adapter, record=Record.NONE)
    loader = loader_with(sessions, adapter)
    state = await loader.refresh()
    assert (state.backend, state.unavailable) == (None, Unavailable.AUDIT_RECORD_MISSING)
    assert loader.warnings() == [UNAVAILABLE]
    assert adapter.backend_.shipped == []

    await activate(owner, adapter, kind="deactivate")
    assert await loader.refresh(force=True) == NOTHING
    await activate(owner, adapter)
    assert (await loader.refresh(force=True)).backend is adapter.backend_
    await activate(owner, adapter, kind="deactivate")
    await activate(owner, adapter, record=Record.NONE)
    state = await loader.refresh(force=True)
    assert (state.backend, state.unavailable) == (None, Unavailable.AUDIT_RECORD_MISSING)


async def test_an_activation_whose_record_is_still_in_the_outbox_waits(
    sessions: Sessions, owner: Sessions
) -> None:
    """Not refused and nothing degraded while the audit writer has not chained the record:
    nothing is loaded and nothing warns; once chained, the backend loads."""
    adapter = RecordingAdapter()
    await activate(owner, adapter, record=Record.PENDING)
    loader = loader_with(sessions, adapter)
    state = await loader.refresh()
    assert (state.backend, state.unavailable) == (None, None)
    assert loader.warnings() == []
    await chain(owner)
    state = await loader.refresh(force=True)
    assert state.backend is adapter.backend_
    assert loader.warnings() == []


async def test_a_report_whose_signature_does_not_verify_is_not_loaded(
    sessions: Sessions, owner: Sessions
) -> None:
    """LY-040: ``signature_verified = true`` in the row is not enough; the worker checks the
    stored report again with the report key, so a stored field changed after signing is
    refused. Without a key, the audit record decides."""
    adapter = RecordingAdapter()
    await activate(owner, adapter, signed_with=OTHER_KEY)
    loader = loader_with(sessions, adapter)
    state = await loader.refresh()
    assert (state.backend, state.unavailable) == (None, Unavailable.REPORT_UNVERIFIED)
    assert loader.warnings() == [UNAVAILABLE]
    keyless = loader_with(sessions, adapter, key=False)
    assert (await keyless.refresh()).backend is adapter.backend_

    await activate(owner, adapter, kind="deactivate")
    await activate(owner, adapter)
    assert (await loader.refresh(force=True)).backend is adapter.backend_
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        await session.execute(
            text("UPDATE layer_conformance_reports SET ran_at = ran_at - interval '1 day'")
        )
    reread = loader_with(sessions, adapter)
    state = await reread.refresh()
    assert (state.backend, state.unavailable) == (None, Unavailable.REPORT_UNVERIFIED)


async def test_another_instance_fails_closed(sessions: Sessions, owner: Sessions) -> None:
    """The activation's ``instanceId`` is the adapter's configured instance."""
    adapter = RecordingAdapter()
    await activate(owner, adapter, instance_id="lakehouse-other")
    loader = loader_with(sessions, adapter)
    state = await loader.refresh()
    assert (state.backend, state.unavailable) == (None, Unavailable.INSTANCE_MISMATCH)
    assert loader.warnings() == [UNAVAILABLE]


async def test_it_polls_at_most_every_five_seconds(sessions: Sessions, owner: Sessions) -> None:
    now = [100.0]
    adapter = RecordingAdapter()

    def find(backend_id: str) -> BackendAdapter | None:
        return adapter if backend_id == "fakelake" else None

    loader = BackendLoader(sessions, adapters=find, report_key=the_key, clock=lambda: now[0])
    assert await loader.refresh() == NOTHING
    await activate(owner, adapter)
    now[0] += POLL_SECONDS - 0.1
    not_read_again_yet = await loader.refresh()
    assert not_read_again_yet == NOTHING
    now[0] += 0.2
    assert (await loader.refresh()).backend is adapter.backend_


async def test_run_refreshes_until_stopped(sessions: Sessions, owner: Sessions) -> None:
    adapter = RecordingAdapter()
    await activate(owner, adapter)

    def find(backend_id: str) -> BackendAdapter | None:
        return adapter if backend_id == "fakelake" else None

    loader = BackendLoader(sessions, adapters=find, report_key=the_key, interval=0.01)
    stop = asyncio.Event()
    running = asyncio.create_task(loader.run(stop))
    for _ in range(100):
        if loader.state.backend is not None:
            break
        await asyncio.sleep(0.01)
    stop.set()
    await running
    assert loader.state.backend is adapter.backend_


async def _get(port: int, path: str) -> str:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    await writer.drain()
    data = await reader.read()
    writer.close()
    return data.decode()


async def test_readyz_warns_while_the_active_backend_is_not_loaded(
    sessions: Sessions, owner: Sessions
) -> None:
    """A warning never makes the worker unready."""
    await activate(owner, RecordingAdapter())
    loader = loader_with(sessions, None)
    tasks.configure(sessions, loader)
    try:
        state = HealthState(ready=True, extra_warnings=tasks.readiness_warnings)
        server = await serve_health(state, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            assert json.loads((await _get(port, "/readyz")).partition("\r\n\r\n")[2]) == {
                "status": "ok"
            }
            await loader.refresh()
            head, _, body = (await _get(port, "/readyz")).partition("\r\n\r\n")
        assert " 200 " in head.splitlines()[0]
        assert json.loads(body) == {"status": "ok", "warnings": [UNAVAILABLE]}
    finally:
        tasks.configure(None)
