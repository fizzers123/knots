"""The CTI source on the advisory page's API (AN-033, ADR 0030 CT5), read only and under
the caller's row level security: the ids from the advisory's own outbox events (the newest
version KNOTS recorded), the producer's name from ``silver.cti_reports`` only when the
caller may read that row; nothing for a caller who cannot see the advisory, and nothing
from an event or a ticket that KNOTS did not write. Synthetic data only."""

import json
from datetime import UTC, datetime
from typing import Final

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.silver import CtiReportRecord
from vibesoar_contracts.ticket_details import ApplicabilityStatus
from vibesoar_db.models import AdvisoryApplicabilityRow, OutboxEvent, Ticket, User
from vibesoar_layers.datasets import RecordWriter

from .conftest import ADVISORY, Caller

CTI_ADVISORY: Final = "SEC-ADV-48401"
REPORT: Final = "report--5d0e1f6a-0c1b-4e56-9a3b-7c2d4e5f6a7b"
PRODUCER: Final = "identity--2f69fe09-5158-5275-8f19-417b650c9008"
COLLECTION: Final = "ebc76be2-9180-5b2d-810d-269de39a3b17"
V1: Final = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
V2: Final = datetime(2026, 10, 29, 6, 0, tzinfo=UTC)
PRODUCER_NAME: Final = "Example National CERT (fictional)"


def report(at: datetime, classification: Classification) -> CtiReportRecord:
    return CtiReportRecord.model_validate(
        {
            "sourceId": "taxii-cti",
            "instanceId": "cti-mock",
            "collectionId": COLLECTION,
            "advisories": True,
            "stixId": REPORT,
            "version": at.isoformat(),
            "name": "Invoice phishing with the 7-Zip bypass (CVE-2025-0411)",
            "cveIds": ["CVE-2025-0411"],
            "tlp": "amber",
            "classification": classification.value,
            "producerId": PRODUCER,
            "producerName": PRODUCER_NAME,
        }
    )


def version_key(record: CtiReportRecord) -> str:
    return str(json.loads(record.model_dump_json(by_alias=True))["version"])


def cti(record: CtiReportRecord) -> dict[str, JsonValue]:
    return {
        "instanceId": record.instance_id,
        "collectionId": record.collection_id,
        "stixId": record.stix_id,
        "originalIds": [],
        "version": version_key(record),
        "keyId": record.stix_id,
        "producerId": record.producer_id,
    }


async def _system_scope(session: AsyncSession, on: bool) -> None:
    await session.execute(
        text("SELECT set_config('vibesoar.system_scope', :v, true)"), {"v": "on" if on else ""}
    )
    await session.execute(
        text("SELECT set_config('vibesoar.max_classification', :v, true)"),
        {"v": "cid" if on else "internal"},
    )


async def cti_advisory(
    session: AsyncSession,
    *,
    source: str = "taxii-cti",
    created_by: str = "vibesoar",
    event_actor: str | None = None,
    silver: Classification = Classification.CONFIDENTIAL,
    later_version: bool = True,
    software_not_read: int = 0,
    criteria: list[str] | None = None,
) -> None:
    """A CTI advisory as the worker step writes it: the ticket, its criteria, its
    ``ticket.created`` (and one later version's note), and the Silver rows."""
    first, second = report(V1, silver), report(V2, silver)
    await _system_scope(session, on=True)
    try:
        session.add(User(id="vibesoar", display_name="KNOTS", active=False))
        await session.flush()
        session.add(
            Ticket(
                id=CTI_ADVISORY,
                type=TicketType.THREAT_ADVISORY,
                title=first.name,
                description_md="From the CTI report (fictional).",
                state="open",
                priority=Priority.MEDIUM,
                classification=Classification.CONFIDENTIAL,
                cid_fields=[],
                assignment_group_id="soc-l2",
                created_by=created_by,
                created_at=V2,
                source=source,
            )
        )
        await session.flush()
        session.add(
            AdvisoryApplicabilityRow(
                ticket_id=CTI_ADVISORY,
                status=ApplicabilityStatus.UNKNOWN,
                checked_at=V2,
                criteria=criteria or ["CVE-2025-0411"],
                matched_service_ids=[],
                matched_host_ids=[],
            )
        )
        events: list[tuple[str, CtiReportRecord]] = [("ticket.created", first)]
        if later_version:
            events.append(("threat_advisory.cti_updated", second))
        for event_type, record in events:
            session.add(
                OutboxEvent(
                    event_type=event_type,
                    aggregate_type="ticket",
                    aggregate_id=CTI_ADVISORY,
                    actor_id=event_actor,
                    payload={
                        "ticketId": CTI_ADVISORY,
                        "via": "taxii-cti",
                        "cti": cti(record),
                        "softwareNotReadCount": software_not_read,
                    },
                )
            )
        writer = RecordWriter(
            layer=RecordLayer.SILVER,
            notebook_id="detection/silver-taxii-cti",
            notebook_version=1,
            outputs=["silver.cti_reports"],
            source="taxii-cti",
        )
        prepared = [
            writer.prepare(
                "silver.cti_reports", json.loads(r.model_dump_json(by_alias=True)), observed_at=V2
            )
            for r in (first, second)
        ]
        await writer.write(session, prepared)
        await session.flush()
    finally:
        await _system_scope(session, on=False)


async def test_the_source_shows_the_newest_version_and_its_producer(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    await cti_advisory(session)
    caller.use("rkeller")
    found = await client.get(f"/advisories/{CTI_ADVISORY}/applicability")
    assert found.status_code == 200, found.text
    assert found.json()["source"] == {
        "kind": "cti",
        "connectorId": "taxii-cti",
        "instanceId": "cti-mock",
        "collectionId": COLLECTION,
        "collectionTitle": None,
        "stixId": REPORT,
        "version": "2026-10-29T06:00:00Z",
        "producerId": PRODUCER,
        "producerName": PRODUCER_NAME,
    }


async def test_a_caller_who_cannot_see_the_advisory_gets_nothing_of_its_source(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    await cti_advisory(session)
    soc_l1_cleared_for_internal = "lmeier"
    caller.use(soc_l1_cleared_for_internal)
    found = await client.get(f"/advisories/{CTI_ADVISORY}/applicability")
    assert found.status_code == 404
    assert REPORT not in found.text
    assert PRODUCER not in found.text
    assert "cti" not in found.text


async def test_a_silver_row_above_the_clearance_gives_the_ids_without_the_name(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    await cti_advisory(session, silver=Classification.CID)
    cleared_for_the_advisory_not_the_cid_row = "rkeller"
    caller.use(cleared_for_the_advisory_not_the_cid_row)
    found = await client.get(f"/advisories/{CTI_ADVISORY}/applicability")
    assert found.status_code == 200, found.text
    source = found.json()["source"]
    assert (source["stixId"], source["producerName"]) == (REPORT, None)


async def test_only_what_knots_wrote_is_a_source(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    events_in_a_persons_name = "rkeller"
    await cti_advisory(session, event_actor=events_in_a_persons_name)
    caller.use("rkeller")
    found = await client.get(f"/advisories/{CTI_ADVISORY}/applicability")
    assert found.status_code == 200, found.text
    assert "source" not in found.json()


async def test_a_ticket_knots_did_not_create_has_no_cti_source(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    await cti_advisory(session, created_by="rkeller")
    caller.use("rkeller")
    found = await client.get(f"/advisories/{CTI_ADVISORY}/applicability")
    assert found.status_code == 200, found.text
    assert "source" not in found.json()


async def test_the_check_says_no_product_was_checked_when_the_software_is_unread(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    await cti_advisory(session, software_not_read=1)
    caller.use("rkeller")
    checked = await client.post(f"/advisories/{CTI_ADVISORY}/applicability")
    assert checked.status_code == 200, checked.text
    assert "no product was checked" in checked.json()["message"]


async def test_a_product_criterion_added_by_hand_is_checked(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    await cti_advisory(session, software_not_read=1, criteria=["CVE-2025-0411", "product:7-zip"])
    caller.use("rkeller")
    checked = await client.post(f"/advisories/{CTI_ADVISORY}/applicability")
    assert checked.status_code == 200, checked.text
    assert "no product was checked" not in checked.json()["message"]


async def test_an_advisory_raised_otherwise_has_no_source(
    session: AsyncSession, client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    checked = await client.post(f"/advisories/{ADVISORY}/applicability")
    assert checked.status_code == 200, checked.text
    assert "source" not in checked.json()
