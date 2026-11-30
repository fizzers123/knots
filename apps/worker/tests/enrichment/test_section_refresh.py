"""BD-013: a refresh of one section without entity ids sees the ticket's subjects.

The sweep (``store.sweep_candidates``) re-queues long ``degraded`` or stuck ``pending``
sections as kinds-only jobs, without the entity ids the first enrichment had. Two shapes
of the live demo lost their device that way and their vulnerabilities section became
"No device on this ticket.":

- SEC-INC-48198 (a history story): the seeded work item has no alert note with an
  ``entityRef`` and its text names no host; only the job of its first enrichment named the
  device (the entities of its signals).
- SEC-INC-48243 (an ingest story): KNOTS created the work item from FortiAnalyzer
  signals that name only IPs; the host came from the routed title, which an analyst then
  renamed.

Here both shapes run on the SEC-INC-48213 mocks (their device is LAPTOP-ZH-0412).
"""

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_db.models import Entity, EntityAlias, Ticket
from vibesoar_worker.enrichment import EnrichmentService

from .conftest import MakeTicket, World

K = ContextSectionKind
DLP_TICKET = "SEC-INC-48198"
DDOS_TICKET = "SEC-INC-48243"
USER = "user:jmeier"
FLOOD_SOURCE = "ip:203.0.113.71"
PORTAL_IP = "ip:198.51.100.40"


async def stored(
    sessions: async_sessionmaker[AsyncSession], ticket_id: str, kind: ContextSectionKind
) -> tuple[ContextStatus, str | None, dict[str, JsonValue]]:
    async with sessions() as session:
        row = (
            await session.execute(
                select(ContextRow.status, ContextRow.message, ContextRow.data).where(
                    ContextRow.ticket_id == ticket_id, ContextRow.kind == kind
                )
            )
        ).one()
        return ContextStatus(row.status), row.message, dict(row.data)


def device_ids(data: dict[str, JsonValue]) -> list[str]:
    devices = data.get("devices")
    assert isinstance(devices, list)
    return [str(d.get("deviceId")) for d in devices if isinstance(d, dict)]


async def history_ticket(make_ticket: MakeTicket) -> str:
    """SEC-INC-48198 as seeded: no ``entityRef`` on its activity, no host in its text."""
    return await make_ticket(
        DLP_TICKET,
        title="DLP and UEBA: departing relationship manager exported a client list",
        description_md=(
            "A relationship manager of Client Advisory ZH exported **Demo Client List B** "
            "from Core Banking and copied it to a private USB device."
        ),
        classification="cid",
        state="in_progress",
    )


async def test_a_vulnerabilities_refresh_finds_the_device_its_first_job_named(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
    world: World,
) -> None:
    ticket = await history_ticket(make_ticket)
    first = await service.enrich(ticket, entity_ids=[USER, demo.LAPTOP])
    assert first is not None
    assert first.sections[K.VULNERABILITIES].status is ContextStatus.OK

    report = await service.enrich(ticket, kinds=[K.VULNERABILITIES])

    assert report is not None
    assert demo.LAPTOP in report.subjects
    status, message, data = await stored(sessions, ticket, K.VULNERABILITIES)
    assert (status, message) == (ContextStatus.OK, None)
    assert device_ids(data) == [demo.LAPTOP]


async def test_the_sweep_retry_of_a_degraded_section_keeps_the_device(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
    world: World,
) -> None:
    """The reachable path: Tenable was down, so the section holds no device of its own;
    the sweep's retry still asks Tenable about the device the other sections looked up."""
    ticket = await history_ticket(make_ticket)
    world.suite.tenable.inject_failure(FailureMode.UNREACHABLE)
    await service.enrich(ticket, entity_ids=[USER, demo.LAPTOP])
    status, _, data = await stored(sessions, ticket, K.VULNERABILITIES)
    assert status is ContextStatus.DEGRADED
    assert "devices" not in data
    world.suite.tenable.clear_failure()

    await service.enrich(ticket, kinds=[K.VULNERABILITIES])

    status, message, data = await stored(sessions, ticket, K.VULNERABILITIES)
    assert (status, message) == (ContextStatus.OK, None)
    assert device_ids(data) == [demo.LAPTOP]


async def test_a_vulnerabilities_refresh_after_a_rename_keeps_the_host_of_the_routed_title(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
    world: World,
) -> None:
    """The ticket is opened as KNOTS opens it: the routed title names the host, the signals
    only IPs."""
    async with sessions() as session, session.begin():
        await session.execute(
            insert(Entity)
            .values(id=demo.LAPTOP, kind="device", display_name=demo.LAPTOP_NAME)
            .on_conflict_do_nothing()
        )
        await session.execute(
            insert(EntityAlias)
            .values(alias=demo.LAPTOP, entity_id=demo.LAPTOP, source="defender-endpoint")
            .on_conflict_do_nothing()
        )
    ticket = await make_ticket(
        DDOS_TICKET,
        title=f"UDP reflection flood towards {demo.LAPTOP_NAME} from 203.0.113.71 (anomaly)",
        description_md=f"- Entities: `{FLOOD_SOURCE}`, `{PORTAL_IP}`",
        entity_refs=(FLOOD_SOURCE,),
    )
    first = await service.enrich(ticket)
    assert first is not None
    assert first.sections[K.VULNERABILITIES].status is ContextStatus.OK
    async with sessions() as session, session.begin():
        await session.execute(
            update(Ticket)
            .where(Ticket.id == ticket)
            .values(title="DDoS on the e-banking portal: login unavailable for 47 minutes")
        )

    report = await service.enrich(ticket, kinds=[K.VULNERABILITIES])

    assert report is not None
    assert demo.LAPTOP in report.subjects
    status, message, data = await stored(sessions, ticket, K.VULNERABILITIES)
    assert (status, message) == (ContextStatus.OK, None)
    assert device_ids(data) == [demo.LAPTOP]
