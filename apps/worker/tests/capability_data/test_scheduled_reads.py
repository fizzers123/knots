"""Scheduled reads (NB-034, extended in NB-041): a Silver notebook's schedule reads its
source's inventory and its events with a cursor, only while a capability that reads that
Silver is switched to ``gold`` (or opted in for its equivalence run); every attempt is a
row of ``scheduled_reads``. With every consumer on ``legacy`` nothing is sent.

Real sandboxed kernels, a scratch database; the broker is a stand-in port that seals one
synthetic item per fetch and records the requests' names and parameters."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import ClassVar

import pytest
from prometheus_client import REGISTRY
from sqlalchemy import delete, text

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_worker.capability_data import runtime as runtime_module
from vibesoar_worker.capability_data.catalog import GoldNotebook, SilverSchedule, StaticNotebooks
from vibesoar_worker.capability_data.runtime import (
    NO_INSTANCE,
    ScheduledReadSettings,
    SwitchGate,
    consumer_sessions,
    consumers_of,
    cursor_instance,
    last_read,
    opted_in_readers,
    record_read,
    source_degraded,
    switch_mode,
)
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import (
    Fetched,
    JsonObject,
    PortRefusedError,
    TickOutcome,
    TickPort,
    TickStatus,
)

from .conftest import MARKER, Sessions, needs_sandbox, notebook_bytes
from .support import OpenGate, Worlds, until

JUSTIFICATION = "Evidence for switching Sandbox to Gold (CHG-2026-141)"

INTAKE_META: JsonObject = {
    "kind": "bronze_intake",
    "capability": "identity",
    "source": "entra-id",
    "outputs": ["bronze.entra-id"],
    "requests": {
        "users": {"effect": "read", "method": "GET", "path": "/users"},
        "audit_logs_sign_ins": {
            "effect": "read",
            "method": "GET",
            "path": "/auditLogs/signIns",
            "query": {"since": "{{ cursor.since | iso8601 }}"},
        },
    },
}
INTAKE_CODE = """import knots

tick = knots.tick()
if tick.operation == "events":
    knots.fetch("audit_logs_sign_ins", since=knots.cursor())
else:
    knots.fetch("users")
"""
INTAKE = KernelSpec(
    notebook_id="identity/bronze-entra-id",
    version=1,
    notebook=notebook_bytes(INTAKE_META, INTAKE_CODE),
)
SCHEDULE = SilverSchedule(
    notebook_id="identity/silver-entra-id", version=1, source="entra-id", every_seconds=5
)


def gold(capability: str, inputs: list[JsonObject], outputs: list[str]) -> GoldNotebook:
    meta: JsonObject = {
        "kind": "gold",
        "capability": capability,
        "inputs": list(inputs),
        "outputs": list(outputs),
    }
    return GoldNotebook.load(f"{capability}/gold", 1, notebook_bytes(meta, "import knots\n"))


IDENTITY = gold(
    "identity",
    [{"dataset": "silver.cloud_accounts", "source": "entra-id", "read": "changes"}],
    ["gold.identity.identities"],
)
UEBA = gold(
    "ueba",
    [{"dataset": "gold.identity.identities"}, {"dataset": "silver.endpoint_machines"}],
    ["gold.ueba.user_activity"],
)
DETECTION = gold("detection", [{"dataset": "silver.signals"}], ["gold.detection.alerts"])


class RecordingPort(TickPort):
    """A broker stand-in: seals one item per fetch, records names and parameters, and
    answers ``unavailable`` while ``down``."""

    calls: ClassVar[list[tuple[str, JsonObject]]] = []
    down: ClassVar[bool] = False

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        RecordingPort.calls.append((name, dict(params)))
        if RecordingPort.down:
            raise PortRefusedError("unavailable")
        item: JsonObject = {
            "id": str(uuid.uuid4()),
            "sha256": "0" * 64,
            "request": name,
            "data": {"displayName": MARKER},
            "record": None,
        }
        return Fetched([item])


def reads(outcome: str) -> float:
    found = REGISTRY.get_sample_value(
        "knots_scheduled_reads_total", {"source": "entra-id", "outcome": outcome}
    )
    return found or 0.0


@pytest.fixture(autouse=True)
def _reset() -> None:
    RecordingPort.calls = []
    RecordingPort.down = False


@pytest.fixture
async def clean(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        await session.execute(delete(db.ScheduledRead))


def test_the_consumers_of_a_source_are_its_readers_and_their_readers() -> None:
    """UEBA reads Identity's Gold, so it consumes what Identity reads. A Silver input
    without a source reads every source the capability may read it from."""
    assert consumers_of("entra-id", [IDENTITY, DETECTION]) == {Capability.IDENTITY}
    assert consumers_of("entra-id", [IDENTITY, UEBA]) == {Capability.IDENTITY, Capability.UEBA}
    assert consumers_of("defender-endpoint", [UEBA]) == {Capability.UEBA}
    assert consumers_of("citrix", [IDENTITY, UEBA, DETECTION]) == frozenset()


def test_an_opted_in_capability_without_gold_in_prod_reads_its_sources() -> None:
    """Nobody is opted in by default. An opted-in capability also reads another
    capability's source it has a Silver input of (Detection reads Entra ID's events)."""
    shadow = frozenset({Capability.IDENTITY, Capability.TICKETING})
    assert opted_in_readers("active-directory", shadow) == {Capability.IDENTITY}
    assert opted_in_readers("servicenow-cmdb", shadow) == {Capability.TICKETING}
    assert opted_in_readers("fortigate", shadow) == frozenset()
    nobody_by_default: frozenset[Capability] = frozenset()
    assert opted_in_readers("active-directory", nobody_by_default) == frozenset()
    assert opted_in_readers("entra-id", frozenset({Capability.DETECTION})) == {Capability.DETECTION}


def test_the_opt_in_names_capabilities() -> None:
    assert ScheduledReadSettings().shadow_capabilities() == frozenset()
    settings = ScheduledReadSettings(shadow=" ueba, identity ,nonsense")
    assert settings.shadow_capabilities() == {Capability.UEBA, Capability.IDENTITY}


async def _switch(owner: Sessions, capability: Capability, mode: CapabilitySwitchMode) -> None:
    run: uuid.UUID | None = None
    async with owner() as session, session.begin():
        if mode is CapabilitySwitchMode.GOLD:
            run = uuid.uuid4()
            now = datetime.now(UTC)
            session.add(
                db.GoldEquivalenceRunRow(
                    id=run,
                    capability=capability,
                    gold_version=1,
                    requested_by="admin1",
                    justification=JUSTIFICATION,
                    started_at=now - timedelta(seconds=5),
                    ended_at=now - timedelta(seconds=1),
                    status=EquivalenceRunStatus.PASSED,
                    consumers=["x"],
                    compared=1,
                )
            )
    async with owner() as session, session.begin():
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                capability=capability,
                mode=mode,
                gold_version=1 if run is not None else None,
                equivalence_run_id=run,
                justification=JUSTIFICATION,
                switched_by="admin2",
            ),
        )


async def test_the_gate_follows_the_latest_switch_and_the_opt_in(
    sessions: Sessions, owner: Sessions
) -> None:
    """Without a switch a capability is on legacy; the rollback closes the gate again."""
    gate = SwitchGate(sessions)
    sandbox = frozenset({Capability.SANDBOX})
    assert not await gate.open(frozenset())
    assert not await gate.open(sandbox)
    await _switch(owner, Capability.SANDBOX, CapabilitySwitchMode.GOLD)
    assert await gate.open(sandbox)
    assert await gate.open(sandbox | {Capability.TICKETING})
    await _switch(owner, Capability.SANDBOX, CapabilitySwitchMode.LEGACY)
    assert not await gate.open(sandbox)
    assert await SwitchGate(sessions, frozenset({Capability.SANDBOX})).open(sandbox)


@needs_sandbox
async def test_with_every_consumer_on_legacy_a_scheduled_read_sends_nothing(
    worlds: Worlds, owner: Sessions, clean: None
) -> None:
    del clean
    world = await worlds.start(
        StaticNotebooks(gold=[IDENTITY], silver=[SCHEDULE]),
        inner=lambda _spec, _request: RecordingPort(),
        extra=[INTAKE],
    )
    await until(lambda: "intake:entra-id" in world.host.held())
    gated = reads("gated")
    world.clock.offset += 5.5
    await until(lambda: reads("gated") > gated)
    assert RecordingPort.calls == []
    assert await last_read(owner, "entra-id") is None


@needs_sandbox
async def test_an_open_read_takes_inventory_and_events_with_a_cursor(
    worlds: Worlds, owner: Sessions, clean: None
) -> None:
    """The first read looks 30 days back; the next read continues at the cursor, less the
    overlap."""
    del clean
    events: list[tuple[str, datetime, TickOutcome]] = []

    async def sink(schedule: SilverSchedule, observed_at: datetime, outcome: TickOutcome) -> None:
        events.append((schedule.source, observed_at, outcome))

    inventory: list[TickOutcome] = []

    async def inventory_sink(schedule: SilverSchedule, outcome: TickOutcome) -> None:
        del schedule
        inventory.append(outcome)

    world = await worlds.start(
        StaticNotebooks(gold=[IDENTITY], silver=[SCHEDULE]),
        inner=lambda _spec, _request: RecordingPort(),
        extra=[INTAKE],
        sinks=[inventory_sink],
        reads=ScheduledReadSettings(shadow="identity", lookback_days=30, overlap_seconds=300),
        events_sink=sink,
    )
    await until(lambda: "intake:entra-id" in world.host.held())
    before = datetime.now(UTC)
    succeeded = reads("succeeded")
    world.clock.offset += 5.5
    await until(lambda: reads("succeeded") > succeeded)
    first = await last_read(owner, "entra-id")
    assert first is not None
    assert (first.status, first.code, first.every_seconds) == ("succeeded", None, 5)
    assert first.cursor_at == first.succeeded_at == first.started_at
    assert [name for name, _ in RecordingPort.calls] == ["users", "audit_logs_sign_ins"]
    since = datetime.fromisoformat(str(RecordingPort.calls[1][1]["since"]))
    expected = first.started_at - timedelta(days=30, seconds=300)
    assert abs((since - expected).total_seconds()) < 1
    assert first.started_at >= before - timedelta(seconds=1)
    [(source, observed_at, outcome)] = events
    assert (source, observed_at) == ("entra-id", first.started_at)
    assert outcome.status is TickStatus.DONE
    assert len(outcome.fetched) == 1
    assert inventory[0].status is TickStatus.DONE
    world.clock.offset += 5.5
    await until(lambda: reads("succeeded") > succeeded + 1)
    since = datetime.fromisoformat(str(RecordingPort.calls[3][1]["since"]))
    assert since == first.started_at - timedelta(seconds=300)
    assert MARKER not in str(await last_read(owner, "entra-id"))


@needs_sandbox
async def test_an_opted_in_first_gold_candidate_opens_its_source_s_read(
    worlds: Worlds, owner: Sessions, clean: None
) -> None:
    """No Gold version in PROD reads Entra ID yet (Identity's first one is in TEST): opted
    in, Identity's contract opens the read for its candidate's equivalence run."""
    del clean
    world = await worlds.start(
        StaticNotebooks(gold=[], silver=[SCHEDULE]),
        inner=lambda _spec, _request: RecordingPort(),
        extra=[INTAKE],
        reads=ScheduledReadSettings(shadow="identity"),
    )
    await until(lambda: "intake:entra-id" in world.host.held())
    succeeded = reads("succeeded")
    world.clock.offset += 5.5
    await until(lambda: reads("succeeded") > succeeded)
    found = await last_read(owner, "entra-id")
    assert found is not None
    assert found.status == "succeeded"
    assert [name for name, _ in RecordingPort.calls] == ["users", "audit_logs_sign_ins"]


@needs_sandbox
async def test_without_the_opt_in_no_gold_in_prod_sends_nothing(
    worlds: Worlds, owner: Sessions, clean: None
) -> None:
    del clean
    world = await worlds.start(
        StaticNotebooks(gold=[], silver=[SCHEDULE]),
        inner=lambda _spec, _request: RecordingPort(),
        extra=[INTAKE],
    )
    await until(lambda: "intake:entra-id" in world.host.held())
    gated = reads("gated")
    world.clock.offset += 5.5
    await until(lambda: reads("gated") > gated)
    assert RecordingPort.calls == []
    assert await last_read(owner, "entra-id") is None


@needs_sandbox
async def test_a_failed_read_is_recorded_and_keeps_its_cursor(
    worlds: Worlds, owner: Sessions, clean: None
) -> None:
    del clean
    world = await worlds.start(
        StaticNotebooks(gold=[IDENTITY], silver=[SCHEDULE]),
        inner=lambda _spec, _request: RecordingPort(),
        extra=[INTAKE],
        read_gate=OpenGate(),
    )
    await until(lambda: "intake:entra-id" in world.host.held())
    world.clock.offset += 5.5
    succeeded = reads("succeeded")
    await until(lambda: reads("succeeded") > succeeded)
    ok = await last_read(owner, "entra-id")
    assert ok is not None
    assert ok.status == "succeeded"
    RecordingPort.down = True
    failed = reads("failed")
    world.clock.offset += 5.5
    await until(lambda: reads("failed") > failed)
    found = await last_read(owner, "entra-id")
    assert found is not None
    assert found.status == "failed"
    assert found.code is not None
    assert found.started_at > ok.started_at
    assert (found.succeeded_at, found.cursor_at) == (ok.succeeded_at, ok.cursor_at)


@needs_sandbox
async def test_switching_the_instance_restarts_the_read_30_days_back_once(
    worlds: Worlds, owner: Sessions, clean: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AN-038: the cursor belongs to the instance it was read from. A source whose instance
    in force names another ``instanceId`` (a bank's own TAXII server instead of the mock
    world) reads as a first read, 30 days back, once only; then it continues at its
    cursor."""
    del clean
    in_force = ["cti-before"]
    monkeypatch.setattr(runtime_module, "cursor_instance", lambda _source: in_force[0])
    world = await worlds.start(
        StaticNotebooks(gold=[IDENTITY], silver=[SCHEDULE]),
        inner=lambda _spec, _request: RecordingPort(),
        extra=[INTAKE],
        read_gate=OpenGate(),
        reads=ScheduledReadSettings(lookback_days=30, overlap_seconds=300),
    )
    await until(lambda: "intake:entra-id" in world.host.held())

    async def one_read() -> tuple[datetime, datetime, str]:
        succeeded = reads("succeeded")
        world.clock.offset += 5.5
        await until(lambda: reads("succeeded") > succeeded)
        found = await last_read(owner, "entra-id")
        assert found is not None
        since = datetime.fromisoformat(str(RecordingPort.calls[-1][1]["since"]))
        return found.started_at, since, found.cursor_instance_id

    first, since, instance = await one_read()
    assert instance == "cti-before"
    assert abs((since - (first - timedelta(days=30, seconds=300))).total_seconds()) < 1
    second, since, instance = await one_read()
    assert (since, instance) == (first - timedelta(seconds=300), "cti-before")
    in_force[0] = "cti-after"
    third, since, instance = await one_read()
    assert instance == "cti-after"
    assert abs((since - (third - timedelta(days=30, seconds=300))).total_seconds()) < 1
    _fourth, since, instance = await one_read()
    assert (since, instance) == (third - timedelta(seconds=300), "cti-after")
    assert second < third


async def test_a_failed_read_keeps_its_cursor_and_the_cursor_s_instance(
    sessions: Sessions, clean: None
) -> None:
    del clean
    now = datetime.now(UTC)
    ok = now - timedelta(seconds=10)
    await record_read(sessions, SCHEDULE, ok, None, ok, cursor_instance_id="cti-before")
    await record_read(sessions, SCHEDULE, now, "kernel_unavailable", None, cursor_instance_id="x1")
    found = await last_read(sessions, "entra-id")
    assert found is not None
    assert (found.cursor_at, found.cursor_instance_id) == (ok, "cti-before")


async def test_every_other_reader_of_the_table_sees_what_it_saw(
    sessions: Sessions, clean: None
) -> None:
    """A writer that names no instance writes ``-`` (migration 0055's default); the health
    rule, ``last_read`` and the firewall gateway's ``session.get`` read the row as before;
    without a ``connectors`` version a source's cursor names no instance."""
    del clean
    now = datetime.now(UTC)
    started = now - timedelta(seconds=10)
    await record_read(sessions, SCHEDULE, started, None, started)
    found = await last_read(sessions, "entra-id")
    assert found is not None
    assert (found.status, found.cursor_at, found.cursor_instance_id) == (
        "succeeded",
        started,
        NO_INSTANCE,
    )
    assert not await source_degraded(sessions, "entra-id", now)
    async with sessions() as session, session.begin():
        await session.execute(SCOPE)
        row = await session.get(db.ScheduledRead, "entra-id")
        assert row is not None
        assert row.succeeded_at == started
    assert cursor_instance("entra-id") == NO_INSTANCE


ITEM = text(
    "INSERT INTO bronze_events (received_at, id, source_id, connector_version, request_name, "
    "transport_id, event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
    "classification, step) VALUES (:at, :id, 'entra-id', 1, 'audit_logs_sign_ins', "
    "'entra-nb041-1', 'sign_in', :at, '{}', 2, :sha, 'confidential', 'intake')"
)
OUTCOME = text(
    "INSERT INTO silver_outcomes (received_at, item_id, flow_id, flow_version, reason, fields) "
    "VALUES (:at, :id, 'identity-silver-entra-id', 1, :reason, '{}')"
)
SCOPE = text(
    "SELECT set_config('vibesoar.max_classification', 'cid', true), "
    "set_config('vibesoar.system_scope', 'on', true)"
)


async def _rejected(owner: Sessions, at: datetime, reason: str) -> None:
    item = uuid.uuid4()
    async with owner() as session, session.begin():
        await session.execute(SCOPE)
        await session.execute(ITEM, {"at": at, "id": item, "sha": "e" * 64})
        await session.execute(OUTCOME, {"at": at, "id": item, "reason": reason})


async def test_a_source_is_degraded_by_its_latest_read_its_age_and_its_rejections(
    sessions: Sessions, owner: Sessions, clean: None
) -> None:
    """What a Gold consumer reads of a source's health. A source never read is degraded,
    and so is a stale one, older than three intervals (5 s here). A schema rejection of an
    item before the latest read does not count, one after it does. A later successful
    read clears it; a failed one degrades it."""
    del clean
    now = datetime.now(UTC)
    assert await source_degraded(sessions, "entra-id", now)
    started = now - timedelta(seconds=10)
    await record_read(sessions, SCHEDULE, started, None, started)
    assert not await source_degraded(sessions, "entra-id", now)
    assert await source_degraded(sessions, "entra-id", now + timedelta(seconds=6))
    await _rejected(owner, started - timedelta(seconds=1), "schema")
    await _rejected(owner, started + timedelta(seconds=1), "no_user")
    assert not await source_degraded(sessions, "entra-id", now)
    await _rejected(owner, started + timedelta(seconds=2), "schema")
    assert await source_degraded(sessions, "entra-id", now)
    later = now - timedelta(seconds=4)
    await record_read(sessions, SCHEDULE, later, None, later)
    assert not await source_degraded(sessions, "entra-id", now)
    await record_read(sessions, SCHEDULE, now, "kernel_unavailable", None)
    assert await source_degraded(sessions, "entra-id", now)
    found = await last_read(sessions, "entra-id")
    assert found is not None
    assert (found.succeeded_at, found.cursor_at) == (later, later)


async def test_a_consumer_without_a_gold_runtime_reads_nothing(sessions: Sessions) -> None:
    """No notebook runtime runs in this test process."""
    assert consumer_sessions() is None
    assert await switch_mode(sessions, Capability.FIREWALL_POLICY) is CapabilitySwitchMode.LEGACY
