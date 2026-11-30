"""The CTI advisory step on the demo world (AN-033, ADR 0030 CT5): the mock's 7-Zip
report becomes one advisory whose applicability check finds ``LAPTOP-ZH-0412``; a second
run, and a concurrent duplicate, create nothing; a new version adds one note, a
``modified``-only version none, a revocation a note only, and a closed advisory is never
reopened. Each creation and note is one outbox event: one activity entry and one audit
record through the real writers.

The mock is read in process (``vibesoar_connectors_mock.taxii``), refined by the Silver
notebook, written to Silver as a Silver run writes it, and read back by the step. Whether
Silver resolves the report's ``software`` (AN-033's contract diff 1) decides one criterion:
the tests hold with and without it."""

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification, TicketType
from vibesoar_contracts.silver import CtiReportRecord, CtiSoftware
from vibesoar_db import models as db
from vibesoar_worker.cti_advisories import plan, sync

from .support import (
    LAPTOP,
    LMEIER,
    NOW,
    RKELLER,
    advisories,
    api,
    criteria_of,
    events,
    one_entry_and_record,
    run_step,
    served,
    service,
    silver,
    version,
    write_activity_and_audit,
    write_silver,
)

CVE = "CVE-2025-0411"
PRODUCT = "product:7-zip = 24.08"


async def mock_report() -> CtiReportRecord:
    """The 7-Zip report of the mock's standard server, as Silver refines it."""
    (report,) = silver(await served(service(), "standard"), "standard")
    assert report.cve_ids == [CVE]
    return report


async def test_the_mock_7zip_report_becomes_one_advisory_that_finds_the_laptop(
    database_url: str,
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
) -> None:
    """TLP:AMBER makes the advisory confidential (CT4). While Silver reads no software,
    the advisory says so. One ``ticket.created`` per advisory."""
    report = await mock_report()
    await write_silver(system, [report])
    outcome = await run_step(system)
    assert (outcome.created, outcome.reports) == (1, 1)

    (advisory,) = await advisories(owner)
    assert advisory.type is TicketType.THREAT_ADVISORY
    assert (advisory.state, advisory.assignment_group_id, advisory.created_by) == (
        "open",
        "soc-l2",
        "vibesoar",
    )
    assert advisory.classification is Classification.CONFIDENTIAL
    assert advisory.title == report.name
    assert "<" not in advisory.description_md.replace("\\<", "")
    expected = [CVE, PRODUCT] if report.software else [CVE]
    assert await criteria_of(owner, advisory.id) == expected
    software_unread = not report.software
    assert ("**Not checked:**" in advisory.description_md) is software_unread

    (created,) = await events(owner)
    assert created.event_type == sync.CREATED
    cti = created.payload["cti"]
    assert isinstance(cti, dict)
    assert cti["stixId"] == report.stix_id
    assert "title" not in created.payload
    assert report.name not in str(created.payload)
    await write_activity_and_audit(owner)
    assert await one_entry_and_record(owner, created) == (1, 1)

    async with api(database_url, RKELLER) as client:
        shown = await client.get(f"/advisories/{advisory.id}/applicability")
        assert shown.status_code == 200, shown.text
        source = shown.json()["source"]
        assert (source["kind"], source["instanceId"], source["stixId"]) == (
            "cti",
            "cti-mock",
            report.stix_id,
        )
        assert source["producerName"] == report.producer_name
        checked = await client.post(f"/advisories/{advisory.id}/applicability")
        assert checked.status_code == 200, checked.text
        body = checked.json()
        assert body["status"] == "applicable"
        assert LAPTOP in body["matchedHostIds"]
        assert ("no product was checked" in body["message"]) is software_unread
        assert body["source"]["stixId"] == report.stix_id


@pytest.mark.parametrize("with_software", [False, True])
async def test_criteria_with_and_without_the_software_of_the_report(
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
    with_software: bool,
) -> None:
    """Silver today gives no software (CVE only); with contract diff 1 it gives 7-Zip 24.08."""
    report = (await mock_report()).model_copy(
        update={"software": [CtiSoftware(name="7-Zip", version="24.08")] if with_software else []}
    )
    await write_silver(system, [report])
    await run_step(system)
    (advisory,) = await advisories(owner)
    expected = [CVE, PRODUCT] if with_software else [CVE]
    assert await criteria_of(owner, advisory.id) == expected
    assert ("**Not checked:**" in advisory.description_md) is not with_software
    async with owner() as session:
        row = await session.get(db.AdvisoryApplicabilityRow, advisory.id)
        assert row is not None
        assert row.message is not None
        assert ("CVE only" in row.message) is not with_software


async def test_a_second_run_creates_nothing(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    await write_silver(system, [await mock_report()])
    first = await run_step(system)
    second = await run_step(system)
    assert (first.created, second.created, second.updated, second.unchanged) == (1, 0, 0, 0)
    assert len(await advisories(owner)) == 1
    assert len(await events(owner, sync.CREATED)) == 1


async def test_concurrent_runs_create_one_advisory(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    await write_silver(system, [await mock_report()])
    reports = await asyncio.gather(run_step(system), run_step(system), run_step(system))
    assert sum(r.created for r in reports) == 1
    assert len(await advisories(owner)) == 1
    assert len(await events(owner, sync.CREATED)) == 1


async def test_a_concurrent_duplicate_that_passed_the_lookup_inserts_nothing(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """Two transactions that both found no advisory: the unique event id lets one win,
    and the other keeps no ticket and no event. The first holds its event id uncommitted,
    so the second's insert waits on it."""
    report = await mock_report()
    (group,) = plan.group([plan.Version(report, "v1")])
    winner, loser = sync.SyncReport(), sync.SyncReport()
    gate = asyncio.Event()

    async def create(out: sync.SyncReport, wait: bool) -> None:
        async with system() as session, session.begin():
            await sync.create_advisory(session, group, NOW, out)
            if wait:
                await gate.wait()

    first = asyncio.create_task(create(winner, wait=True))
    await asyncio.sleep(0.5)
    second = asyncio.create_task(create(loser, wait=False))
    await asyncio.sleep(0.5)
    assert not second.done()
    gate.set()
    await asyncio.gather(first, second)
    assert (winner.created, loser.created, loser.conflicts) == (1, 0, 1)
    assert len(await advisories(owner)) == 1
    assert len(await events(owner, sync.CREATED)) == 1


async def test_a_new_version_adds_one_note_and_a_modified_only_one_none(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """KNOTS never rewrites the advisory's description."""
    report = await mock_report()
    await write_silver(system, [report])
    await run_step(system)
    (advisory,) = await advisories(owner)

    only_modified = version(report, report.version + timedelta(hours=1))
    await write_silver(system, [only_modified])
    quiet = await run_step(system)
    assert (quiet.updated, quiet.unchanged) == (0, 1)

    changed = version(
        report, report.version + timedelta(hours=2), description="Now also via HTML mail."
    )
    await write_silver(system, [changed])
    noted = await run_step(system)
    again = await run_step(system)
    assert (noted.updated, again.updated, again.created) == (1, 0, 0)

    (note,) = await events(owner, sync.UPDATED)
    assert note.aggregate_id == advisory.id
    assert note.payload["fields"] == ["description"]
    assert "HTML" not in str(note.payload)
    await write_activity_and_audit(owner)
    assert await one_entry_and_record(owner, note) == (1, 1)
    async with owner() as session:
        entry = await session.scalar(
            select(db.ActivityEntry).where(db.ActivityEntry.event_ref == str(note.event_id))
        )
        assert entry is not None
        assert entry.text_md.startswith("KNOTS noted a new version of the CTI report")
        assert entry.via == "taxii-cti"
        ticket = await session.get(db.Ticket, advisory.id)
        assert ticket is not None
        assert ticket.description_md == advisory.description_md


async def test_a_revocation_is_a_note_only_and_a_closed_advisory_stays_closed(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    report = await mock_report()
    await write_silver(system, [report])
    await run_step(system)
    (advisory,) = await advisories(owner)
    async with owner() as session, session.begin():
        await session.execute(
            update(db.Ticket).where(db.Ticket.id == advisory.id).values(state="closed")
        )

    revoked = version(report, report.version + timedelta(hours=1), revoked=True)
    await write_silver(system, [revoked])
    outcome = await run_step(system)
    assert (outcome.revoked, outcome.updated, outcome.created) == (1, 0, 0)
    (note,) = await events(owner, sync.REVOKED)
    assert note.payload["verb"] == "noted that the CTI report was revoked by its source"

    changed = version(revoked, revoked.version + timedelta(hours=1), name="Renamed (fictional)")
    await write_silver(system, [changed])
    later = await run_step(system)
    assert (later.revoked, later.updated, later.created) == (0, 1, 0)
    (after,) = await advisories(owner)
    assert (after.state, after.title) == ("closed", advisory.title)


async def test_only_an_advisory_collection_of_the_instance_in_force_creates_one(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    report = await mock_report()
    await write_silver(system, [report.model_copy(update={"advisories": False})])
    assert (await run_step(system)).not_advisory == 1
    await write_silver(system, [version(report, report.version + timedelta(hours=1))])
    no_collection_configured: tuple[()] = ()
    assert (await run_step(system, flavors=no_collection_configured)).not_advisory == 1
    assert await advisories(owner) == []


async def test_a_revoked_report_never_becomes_an_advisory(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    report = await mock_report()
    await write_silver(system, [report.model_copy(update={"revoked": True})])
    assert (await run_step(system)).revoked_not_created == 1
    assert await advisories(owner) == []


async def test_the_opencti_like_tenant_gives_one_advisory_by_its_rewritten_ids(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """OpenCTI serves its own ids with the producer's in ``stix_ids`` and sets ``modified``
    to its update time (CT2): a later read of the same report keeps one advisory. The
    producer's id is kept as an alias."""
    first = silver(await served(service(), "opencti"), "opencti")
    (report,) = first
    assert report.original_ids
    await write_silver(system, first)
    assert (await run_step(system, flavors=("opencti",))).created == 1
    later = version(report, report.version + timedelta(days=1))
    await write_silver(system, [later])
    outcome = await run_step(system, flavors=("opencti",))
    assert (outcome.created, outcome.unchanged) == (0, 1)
    (advisory,) = await advisories(owner)
    assert await criteria_of(owner, advisory.id) == ([CVE, PRODUCT] if report.software else [CVE])


async def test_a_reader_who_cannot_see_the_advisory_gets_nothing_of_its_source(
    database_url: str,
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
) -> None:
    await write_silver(system, [await mock_report()])
    await run_step(system)
    (advisory,) = await advisories(owner)
    async with api(database_url, LMEIER) as client:
        shown = await client.get(f"/advisories/{advisory.id}/applicability")
        assert shown.status_code == 404
        assert "cti" not in shown.text
        assert "report--" not in shown.text
