"""Only the instance in force is live (AN-038): Silver keeps the rows of an instance that is
no longer configured, but its ``cti.<instance>`` attributes keep every indicator with its
state, none active, so its intel never matches again; the run that switches it off writes
one audit record, a run that finds it off writes nothing. Synthetic rows only."""

from datetime import timedelta
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_db import models as db
from vibesoar_worker.cti_indicators import sync, tasks
from vibesoar_worker.cti_indicators.silver_parameters import configured_instance_id

from .configured import demo_v2, in_force
from .test_sync import NOW, T0, attributes, matches, row

OLD: Final = "indicator--c55111db-74ad-56fe-b0ad-91fd97dc39d7"
NEW: Final = "indicator--d55111db-74ad-56fe-b0ad-91fd97dc39d7"
OLD_ENTITY: Final = "ip:198.51.100.70"
NEW_ENTITY: Final = "ip:198.51.100.71"
UNKNOWN_ENTITY: Final = "ip:198.51.100.72"
OPENCTI: Final = (
    ("instanceId: cti-mock # names", "instanceId: cti-opencti # names"),
    (
        "readCollections: ebc76be2-9180-5b2d-810d-269de39a3b17",
        "readCollections: 95083b28-7c43-5b36-9a9e-2efb294bea46",
    ),
)


def of(instance_id: str, record: CtiIndicatorRecord) -> CtiIndicatorRecord:
    return record.model_copy(update={"instance_id": instance_id})


async def apply(
    system: async_sessionmaker[AsyncSession],
    records: list[CtiIndicatorRecord],
    live: frozenset[str],
) -> sync.SyncReport:
    async with system() as session, session.begin():
        return await sync.apply(session, records, NOW, live=live)


async def switched_off_events(owner: async_sessionmaker[AsyncSession]) -> list[tuple[str, str]]:
    async with owner() as session:
        rows = await session.execute(
            select(db.OutboxEvent.aggregate_type, db.OutboxEvent.aggregate_id)
            .where(db.OutboxEvent.event_type == sync.SWITCHED_OFF_EVENT)
            .order_by(db.OutboxEvent.id)
        )
        return [(a, i) for a, i in rows]


async def test_a_switched_off_instance_stops_matching_with_one_audit_record(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """Idempotent: a run that finds it switched off writes nothing. The record is an audit
    record alone, never a ticket's note."""
    old = [row(OLD, OLD_ENTITY)]
    await apply(system, old, frozenset({"cti-mock"}))
    assert matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
    report = await apply(system, old, frozenset({"cti-opencti"}))
    assert report.switched_off == 1
    attrs = await attributes(owner, OLD_ENTITY)
    assert not matches(attrs, OLD_ENTITY)
    value = attrs["cti.cti-mock"]
    assert isinstance(value, dict)
    assert (value["active"], value[sync.IN_FORCE]) == (False, False)
    [entry] = value["indicators"]
    assert (entry["stixId"], entry["state"], entry["active"]) == (OLD, "active", False)
    assert await switched_off_events(owner) == [(sync.INSTANCE_AGGREGATE, "cti-mock")]
    again = await apply(system, old, frozenset({"cti-opencti"}))
    assert (again.switched_off, again.entities_updated) == (0, 0)
    assert await switched_off_events(owner) == [(sync.INSTANCE_AGGREGATE, "cti-mock")]
    async with owner() as session:
        notes = await session.scalar(
            select(db.ActivityEntry.id).where(db.ActivityEntry.entity_ref == OLD_ENTITY)
        )
    assert notes is None


async def test_an_instance_not_in_force_creates_no_node_and_its_intel_never_matches(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """Valid for another day at its source, it still stops matching once switched off."""
    valid = row(OLD, OLD_ENTITY).model_copy(update={"valid_until": NOW + timedelta(days=1)})
    await apply(system, [valid], frozenset())
    assert not await _exists(owner, OLD_ENTITY)
    await apply(system, [valid], frozenset({"cti-mock"}))
    assert matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
    await apply(system, [valid], frozenset())
    assert not matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)


async def _exists(owner: async_sessionmaker[AsyncSession], entity: str) -> bool:
    async with owner() as session:
        return await session.get(db.Entity, entity) is not None


async def test_the_instance_in_force_stays_live_beside_a_switched_off_one(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    records = [row(OLD, OLD_ENTITY), of("cti-opencti", row(NEW, NEW_ENTITY))]
    await apply(system, records, frozenset({"cti-mock", "cti-opencti"}))
    report = await apply(system, records, frozenset({"cti-opencti"}))
    assert report.switched_off == 1
    assert not matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
    new = await attributes(owner, NEW_ENTITY)
    assert matches(new, NEW_ENTITY)
    value = new["cti.cti-opencti"]
    assert isinstance(value, dict)
    assert sync.IN_FORCE not in value


async def test_configured_again_the_instance_matches_again(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    old = [row(OLD, OLD_ENTITY, T0)]
    await apply(system, old, frozenset({"cti-mock"}))
    await apply(system, old, frozenset())
    assert not matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
    await apply(system, old, frozenset({"cti-mock"}))
    assert matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)


async def test_the_task_takes_the_instance_in_force_from_the_connectors_version(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """The switch on knots-test: ``taxii-cti`` from ``cti-mock`` to ``cti-opencti``."""
    records = [row(OLD, OLD_ENTITY), of("cti-opencti", row(NEW, NEW_ENTITY))]

    async def load(_session: AsyncSession) -> list[CtiIndicatorRecord]:
        return records

    assert configured_instance_id(demo_v2()) == "cti-mock"
    tasks.configure(system, clock=lambda: NOW, load=load, in_force=in_force(demo_v2()))
    try:
        await tasks.run()
        assert matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
        assert not await _exists(owner, NEW_ENTITY)
        tasks.configure(system, clock=lambda: NOW, load=load, in_force=in_force(demo_v2(*OPENCTI)))
        report = await tasks.run()
    finally:
        tasks.configure(None)
    assert report.switched_off == 1
    assert not matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
    assert matches(await attributes(owner, NEW_ENTITY), NEW_ENTITY)


async def test_without_a_version_in_force_no_instance_is_live(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """Deny by default: no ``connectors`` version, a switched-off or a removed instance."""
    old = [row(OLD, OLD_ENTITY)]
    await apply(system, old, frozenset({"cti-mock"}))

    async def load(_session: AsyncSession) -> list[CtiIndicatorRecord]:
        return old

    off = demo_v2(
        (
            "tenant: prod\n    secrets: { api-token: taxii-cti/",
            "tenant: prod\n    enabled: false\n    secrets: { api-token: taxii-cti/",
        )
    )
    assert configured_instance_id(off) is None
    assert configured_instance_id(None) is None
    tasks.configure(system, clock=lambda: NOW, load=load, in_force=in_force(None))
    try:
        report = await tasks.run()
    finally:
        tasks.configure(None)
    assert report.switched_off == 1
    assert not matches(await attributes(owner, OLD_ENTITY), OLD_ENTITY)
    assert not await _exists(owner, UNKNOWN_ENTITY)
