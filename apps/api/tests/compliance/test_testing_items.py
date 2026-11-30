"""LV-013: a work item tagged ``testing`` (canaries, rehearsals) has no reporting
obligation: no regime, no deadline in the overview, no decision, draft or submission."""

from datetime import UTC, datetime

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db.models import Ticket, TicketTag
from vibesoar_db.rls import apply_system_scope

from .conftest import INCIDENT, Caller, outbox_count

TESTING = "SEC-INC-49001"
REAL_TWIN = "SEC-INC-49002"


async def add_incidents(session: AsyncSession) -> None:
    """Two identical open incidents; only the first is tagged ``testing`` (system scope,
    as KNOTS tags canary items)."""
    await apply_system_scope(session)
    for ticket_id in (TESTING, REAL_TWIN):
        session.add(
            Ticket(
                id=ticket_id,
                type=TicketType.INCIDENT,
                title="KNOTS canary: synthetic credential theft",
                state="in_progress",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                discovered_at=datetime(2026, 10, 30, 8, tzinfo=UTC),
                created_at=datetime(2026, 10, 30, 8, tzinfo=UTC),
            )
        )
    await session.flush()
    session.add(TicketTag(ticket_id=TESTING, tag_id=TESTING_TAG))
    await session.flush()
    await session.execute(
        text(
            "SELECT set_config('vibesoar.system_scope', '', true), "
            "set_config('vibesoar.max_classification', '', true)"
        )
    )


async def test_no_regime_applies_to_a_testing_item(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await add_incidents(session)
    testing = await client.get(f"/tickets/{TESTING}/reporting")
    real = await client.get(f"/tickets/{REAL_TWIN}/reporting")
    assert testing.status_code == 200
    assert testing.json() == []
    assert real.status_code == 200
    assert len(real.json()) > 0


async def test_no_testing_item_has_a_reporting_deadline(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await add_incidents(session)
    response = await client.get("/reporting/deadlines")
    assert response.status_code == 200, response.text
    tickets = {item["ticketId"] for item in response.json()}
    assert REAL_TWIN in tickets
    assert INCIDENT in tickets
    assert TESTING not in tickets


async def test_nothing_is_recorded_for_a_testing_item(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """Its real twin can still be assessed."""
    await add_incidents(session)
    before = await outbox_count(session)
    decision = await client.put(
        f"/tickets/{TESTING}/reporting/finma/assessment",
        json={"applies": True, "criteriaMet": ["successful-attack"], "rationale": "test"},
    )
    draft = await client.post(
        f"/tickets/{TESTING}/reporting/finma/drafts", json={"ruleId": "initial"}
    )
    submission = await client.post(
        f"/tickets/{TESTING}/reporting/finma/submissions",
        json={
            "ruleId": "initial",
            "submittedAt": "2026-10-30T08:30:00Z",
            "authorityReference": "FINMA-2026-10-0099",
        },
    )
    assert [decision.status_code, draft.status_code, submission.status_code] == [404] * 3
    assert await outbox_count(session) == before
    real = await client.put(
        f"/tickets/{REAL_TWIN}/reporting/finma/assessment",
        json={"applies": True, "criteriaMet": ["successful-attack"], "rationale": "real"},
    )
    assert real.status_code in (200, 204), real.text
    del caller
