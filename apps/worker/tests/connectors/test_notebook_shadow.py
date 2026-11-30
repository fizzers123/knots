"""NB-023: the recorder's side of the read and request shadows of Bronze notebooks: every
4th PROD tick or call at most, one candidate tick in flight per kernel, the comparison by
id, a candidate error counted and never raised. The candidates here are stand-ins; the
kernels are in ``tests/kernel_host/test_bronze_shadows.py``."""

import asyncio
from collections.abc import Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ConnectorEvent, InventoryItem
from vibesoar_contracts.connector_content import ConnectorShadowKind
from vibesoar_contracts.enums import EntityKind
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.shadow import (
    NotebookReadCandidate,
    ReadCounts,
    RequestCandidate,
    ShadowRecorder,
    ShadowSettings,
    compare_inventory,
    compare_refs,
)

NOW = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
SINCE = NOW - timedelta(hours=6)
SOURCE = "defender-xdr"


def event(n: int, *, severity: str = "high", at: datetime | None = None) -> ConnectorEvent:
    return ConnectorEvent(
        id=f"alert-{n:04d}",
        kind="alert",
        occurred_at=at or NOW - timedelta(minutes=n + 1),
        entity_ids=["device:laptop-zh-0412"],
        payload={"severity": severity, "n": n},
    )


@dataclass
class Reader:
    events: list[ConnectorEvent] = field(default_factory=list)
    inventory: list[InventoryItem] = field(default_factory=list)
    calls: int = 0
    fail: bool = False
    gate: asyncio.Event | None = None

    async def read_events(self, since: datetime) -> Sequence[ConnectorEvent]:
        self.calls += 1
        if self.gate is not None:
            await self.gate.wait()
        if self.fail:
            raise RuntimeError("candidate broke")
        return list(self.events)

    async def read_inventory(self) -> Sequence[InventoryItem]:
        self.calls += 1
        return list(self.inventory)


@dataclass
class Answerer:
    cites: dict[str, str]
    calls: int = 0

    async def answer(self, kind: str, params: Mapping[str, JsonValue]) -> Mapping[str, str]:
        self.calls += 1
        return dict(self.cites)


def recorder(**changes: object) -> ShadowRecorder:
    return ShadowRecorder(ShadowSettings.model_validate({"timeout_seconds": 5.0, **changes}))


def read_candidate(reader: Reader) -> NotebookReadCandidate:
    return NotebookReadCandidate(
        SOURCE, "detection/bronze-defender-xdr", uuid4(), 2, uuid4(), reader
    )


def counts(
    found: ShadowRecorder, candidate: NotebookReadCandidate | RequestCandidate
) -> ReadCounts:
    reads, plans = found.pending()
    assert not plans
    key = (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.READ)
    assert set(reads) == {key}
    return reads[key]


async def test_an_unchanged_candidate_ticks_on_every_fourth_prod_tick_and_is_all_same() -> None:
    """Each PROD tick waits for its product and the shadow runs meanwhile: at most a
    quarter more reads (K7)."""
    prod = [event(n) for n in range(5)]
    reader = Reader(events=list(prod))
    found = recorder()
    candidate = read_candidate(reader)
    found.set_notebook_candidates({SOURCE: candidate}, {})
    started: list[bool] = []
    for _ in range(12):
        started.append(found.after_tick(SOURCE, "events", SINCE, NOW, prod))
        await found.drain()
    assert started == [False, False, False, True] * 3
    assert reader.calls == 3
    done = counts(found, candidate)
    assert (done.polls, done.same, done.changed, done.new, done.missing, done.errors) == (
        3,
        15,
        0,
        0,
        0,
        0,
    )


async def test_by_id_same_changed_new_and_missing_with_the_field_names() -> None:
    prod = [event(1), event(2), event(3)]
    theirs = [event(1), event(2, severity="low"), event(4)]
    candidate = read_candidate(Reader(events=theirs))
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    for _ in range(4):
        found.after_tick(SOURCE, "events", SINCE, NOW, prod)
    await found.drain()
    done = counts(found, candidate)
    assert (done.same, done.changed, done.new, done.missing) == (1, 1, 1, 1)
    assert done.changed_fields == {"severity"}


async def test_only_items_before_the_prod_tick_are_compared() -> None:
    late = event(9, at=NOW + timedelta(seconds=1))
    candidate = read_candidate(Reader(events=[event(1), late]))
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    for _ in range(4):
        found.after_tick(SOURCE, "events", SINCE, NOW, [event(1)])
    await found.drain()
    done = counts(found, candidate)
    assert (done.same, done.new) == (1, 0)


async def test_a_candidate_error_is_counted_and_never_reaches_the_prod_tick() -> None:
    candidate = read_candidate(Reader(events=[event(1)], fail=True))
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    for _ in range(4):
        assert found.after_tick(SOURCE, "events", SINCE, NOW, [event(1)]) in (True, False)
    await found.drain()
    done = counts(found, candidate)
    assert (done.polls, done.errors) == (0, 1)


async def test_a_busy_candidate_starts_no_second_tick() -> None:
    """The 8th tick finds the 4th's shadow still running."""
    gate = asyncio.Event()
    reader = Reader(events=[event(1)], gate=gate)
    candidate = read_candidate(reader)
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    started = [found.after_tick(SOURCE, "events", SINCE, NOW, [event(1)]) for _ in range(8)]
    await asyncio.sleep(0)
    gate.set()
    await found.drain()
    assert started.count(True) == 1
    assert reader.calls == 1


async def test_inventory_ticks_compare_by_entity_id() -> None:
    def item(n: int, name: str) -> InventoryItem:
        return InventoryItem(
            entity_id=f"device:host-{n}", kind=EntityKind.DEVICE, display_name=name
        )

    prod = [item(1, "HOST-1"), item(2, "HOST-2")]
    candidate = read_candidate(Reader(inventory=[item(1, "HOST-1"), item(2, "Host 2")]))
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    for _ in range(4):
        found.after_tick(SOURCE, "inventory", None, NOW, prod)
    await found.drain()
    done = counts(found, candidate)
    assert (done.same, done.changed, done.new, done.missing) == (1, 1, 0, 0)
    assert done.changed_fields == {"displayName"}
    assert compare_inventory(prod, prod[:1]).missing == 1


async def test_without_a_candidate_or_a_recorder_nothing_runs() -> None:
    found = recorder()
    assert found.after_tick(SOURCE, "events", SINCE, NOW, [event(1)]) is False
    shadow.install(None)
    assert shadow.after_tick(SOURCE, "events", SINCE, NOW, []) is False
    assert shadow.after_query(SOURCE, "alerts", {}, {}) is False


async def test_the_activation_loop_never_clears_the_notebook_candidates() -> None:
    candidate = read_candidate(Reader())
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    found.set_candidates({}, {})
    assert found.notebook_read_candidate(SOURCE) is candidate
    found.set_notebook_candidates({}, {})
    assert found.notebook_read_candidate(SOURCE) is None


def request_candidate(cites: dict[str, str]) -> tuple[RequestCandidate, Answerer]:
    answerer = Answerer(cites)
    return (
        RequestCandidate(
            "fortigate", "firewall_policy/bronze-fortigate-requests", uuid4(), 2, uuid4(), answerer
        ),
        answerer,
    )


def ids(*numbers: int) -> dict[str, str]:
    return {str(UUID(int=n)): f"{n:064x}" for n in numbers}


async def test_the_request_shadow_answers_every_fourth_call_and_compares_the_cited_ids() -> None:
    candidate, answerer = request_candidate(ids(1, 2, 5))
    found = recorder()
    found.set_notebook_candidates({}, {"fortigate": candidate})
    prod: dict[str, str | None] = {**ids(1, 3), str(UUID(int=2)): "f" * 64}
    for _ in range(8):
        assert found.after_query("fortigate", "address_objects", {}, prod) in (True, False)
        await found.drain()
    assert answerer.calls == 2
    done = counts(found, candidate)
    assert (done.polls, done.same, done.changed, done.new, done.missing) == (2, 2, 2, 2, 2)
    assert done.changed_fields == {"payload"}


def test_refs_without_prod_hashes_compare_by_id_only() -> None:
    compared = compare_refs(dict.fromkeys(ids(1, 2)), ids(1, 2))
    assert (compared.same, compared.changed, compared.new, compared.missing) == (2, 0, 0, 0)


async def test_counts_of_notebook_candidates_restore_after_a_failed_flush() -> None:
    candidate = read_candidate(Reader(events=[event(1)]))
    found = recorder()
    found.set_notebook_candidates({SOURCE: candidate}, {})
    for _ in range(4):
        found.after_tick(SOURCE, "events", SINCE, NOW, [event(1)])
    await found.drain()

    class Broken(AbstractAsyncContextManager[AsyncSession]):
        async def __aenter__(self) -> AsyncSession:
            raise OSError("database down")

        async def __aexit__(self, *_: object) -> None:
            return None

    with pytest.raises(OSError, match="database down"):
        await found.flush(Broken)
    assert counts(found, candidate).polls == 1
