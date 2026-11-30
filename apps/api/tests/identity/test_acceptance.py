"""VS-024 acceptance criteria, end to end with the real worker engine and AD mock.

1. Jana Meier's three groups each show their request ticket.
2. A temporary removal is restored automatically when SEC-INC-48213 is resolved, and both
   events appear in the activity feed.
"""

from dataclasses import dataclass
from uuid import UUID

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock.active_directory import ActiveDirectoryMock
from vibesoar_connectors_mock.entra_id import EntraIdMock
from vibesoar_contracts.enums import ActionRunStatus, EdgeKind
from vibesoar_db.models import ActivityEntry, AuditRecord, Edge, OutboxEvent
from vibesoar_db.rls import SystemScopedSession
from vibesoar_worker.actions.service import ActionService

from .conftest import (
    INCIDENT,
    JANA,
    JANA_GROUPS,
    Caller,
    Deferred,
    run_reconciler,
)

ADVISORY = "gg-fs-zh01-finance-rw"
"""Jana Meier's write access to the Finance share, granted by ACC-REQ-30551 in the test
data and in the AD mock (VS-041 seed). The name is kept from the first story."""
ADVISORY_REQUEST = JANA_GROUPS[ADVISORY]
MEMBERSHIP = f"group:{ADVISORY}:member:{JANA}"


@dataclass
class Worker:
    """The worker's real action engine on the test transaction, with the AD and Entra mocks."""

    service: ActionService
    ad: ActiveDirectoryMock

    async def run(self, deferred: Deferred) -> list[ActionRunStatus]:
        ids = list(deferred.run_ids)
        deferred.run_ids.clear()
        return [await self.service.execute_run(i, final_attempt=True) for i in ids]


async def _no_defer(_: UUID) -> None:
    return None


@pytest.fixture
async def worker(connection: AsyncConnection, session: AsyncSession) -> Worker:
    """After the seed (``session``); every transaction in system scope, as the worker's
    ``system_sessions``."""
    del session
    ad = ActiveDirectoryMock()
    registry = ConnectorRegistry()
    await registry.register(ad)
    await registry.register(EntraIdMock())
    sessions = async_sessionmaker(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
        sync_session_class=SystemScopedSession,
    )
    return Worker(ActionService(sessions, registry, defer=_no_defer), ad)


async def test_jana_meiers_three_groups_each_show_their_request_ticket(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The entity graph serves the same provenance for each permission."""
    caller.use("aweber")
    response = await client.get(f"/identity/users/{JANA}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["displayName"] == "Jana Meier"
    shown = {m["groupId"]: m["provenance"] for m in body["memberships"]}
    assert {g: p["requestTicketId"] for g, p in shown.items()} == JANA_GROUPS
    for group_id, provenance in shown.items():
        assert provenance["objectId"] == f"group:{group_id}:member:{JANA}"
        assert provenance["businessOwnerId"] in {"nbaumann", "msteiner"}
        assert provenance["reason"]
        assert [a["step"] for a in provenance["approvals"]] == [1, 2]
        assert all(a["decision"] == "approve" for a in provenance["approvals"])
    assert all(m["state"] == "active" for m in body["memberships"])

    for group_id, request in JANA_GROUPS.items():
        graph = await client.get(f"/entities/group:{group_id}:member:{JANA}/provenance")
        assert graph.status_code == 200, graph.text
        assert graph.json()["requestTicketId"] == request


async def test_a_reader_without_access_to_the_request_sees_the_ticket_but_not_approvals(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    soc_analyst_not_involved_in_the_iam_tickets = "rkeller"
    caller.use(soc_analyst_not_involved_in_the_iam_tickets)
    body = (await client.get(f"/identity/users/{JANA}")).json()
    assert {m["groupId"]: m["provenance"]["requestTicketId"] for m in body["memberships"]} == (
        JANA_GROUPS
    )
    assert all(m["provenance"]["approvals"] == [] for m in body["memberships"])


async def _resolve_incident(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("avogel")
    for state in ("eradication", "recovery", "resolved"):
        response = await client.post(f"/tickets/{INCIDENT}/transitions", json={"toState": state})
        assert response.status_code == 200, response.text


async def _membership(client: httpx.AsyncClient, caller: Caller) -> dict[str, object]:
    previous = caller.principal
    caller.use("aweber")
    body = (await client.get(f"/identity/users/{JANA}")).json()
    caller.principal = previous
    [found] = [m for m in body["memberships"] if m["groupId"] == ADVISORY]
    assert isinstance(found, dict)
    return found


async def _member_edge(session: AsyncSession) -> int:
    return int(
        await session.scalar(
            select(func.count())
            .select_from(Edge)
            .where(
                Edge.from_id == f"user:{JANA}",
                Edge.to_id == f"group:{ADVISORY}",
                Edge.kind == EdgeKind.MEMBER_OF,
            )
        )
        or 0
    )


async def _both_events_reach_the_incidents_feed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> tuple[OutboxEvent, OutboxEvent]:
    """Both events, with their documented payload keys, reach the incident's feed."""
    events = {
        e.event_type: e
        for e in await session.scalars(
            select(OutboxEvent).where(OutboxEvent.event_type.like("identity.%"))
        )
    }
    removal = events["identity.temporary_removal_requested"]
    revert = events["identity.temporary_removal_reverted"]
    assert removal.actor_id == "avogel"
    assert revert.actor_id is None
    for event in (removal, revert):
        assert event.payload["ticketId"] == INCIDENT
        assert {"verb", "object", "via", "viaLabel", "entityRef", "userId", "membershipIds"} <= (
            set(event.payload)
        )
        assert "reason" not in event.payload
    assert revert.payload["requestTicketIds"] == [ADVISORY_REQUEST]

    await process_pending(session, limit=1000)
    caller.use("avogel")
    feed = await client.get(f"/tickets/{INCIDENT}/activity", params={"filter": "history"})
    assert feed.status_code == 200, feed.text
    texts = [e["textMd"] for e in feed.json()["items"]]
    assert any(
        "temporarily removed jmeier from GG-FS-ZH01-Finance-RW until this incident is resolved" in t
        for t in texts
    ), texts
    assert any(
        t.startswith("KNOTS restored jmeier to GG-FS-ZH01-Finance-RW because the incident")
        for t in texts
    ), texts
    removal_entry = await session.scalar(
        select(ActivityEntry).where(ActivityEntry.event_ref == str(removal.event_id))
    )
    revert_entry = await session.scalar(
        select(ActivityEntry).where(ActivityEntry.event_ref == str(revert.event_id))
    )
    assert removal_entry is not None
    assert revert_entry is not None
    assert removal_entry.ticket_id == revert_entry.ticket_id == INCIDENT
    assert removal_entry.entity_ref == f"user:{JANA}"
    return removal, revert


async def _one_audit_record_each_in_an_intact_chain(
    session: AsyncSession, events: tuple[OutboxEvent, OutboxEvent]
) -> None:
    await session.run_sync(lambda s: append_all(s))
    for event in events:
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        assert records == 1
    assert (await session.run_sync(lambda s: verify_database(s))).ok


async def test_temporary_removal_is_restored_when_the_incident_is_resolved(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    deferred: Deferred,
    worker: Worker,
) -> None:
    """The removal is medium risk, so it waits for four-eyes. Not resolved yet, nothing is
    restored; once resolved, the user is back in AD, with the original request ticket as
    provenance."""
    assert (JANA, ADVISORY) in worker.ad.members

    caller.use("avogel")
    response = await client.post(
        "/identity/temporary-removals",
        json={
            "ticketId": INCIDENT,
            "userId": JANA,
            "groupIds": [ADVISORY],
            "reason": "Credentials stolen; keep client data out of reach until contained",
        },
    )
    assert response.status_code == 202, response.text
    [run] = response.json()["runs"]
    assert run["run"]["actionId"] == "directory.remove_group_member"
    assert run["run"]["status"] == "waiting_for_approval"
    assert run["run"]["params"]["requestTicketId"] == INCIDENT
    assert deferred.run_ids == []

    caller.use("skaufmann")
    decided = await client.post(
        f"/identity/action-runs/{run['run']['id']}/decision", json={"decision": "approve"}
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["run"]["status"] == "queued"
    assert await worker.run(deferred) == [ActionRunStatus.SUCCEEDED]
    assert (JANA, ADVISORY) not in worker.ad.members

    await run_reconciler(session, deferred)
    suspended = await _membership(client, caller)
    assert suspended["state"] == "suspended"
    assert await _member_edge(session) == 0

    await run_reconciler(session, deferred)
    assert deferred.run_ids == []

    await _resolve_incident(client, caller)
    await run_reconciler(session, deferred)
    assert (await _membership(client, caller))["state"] == "restoring"
    assert len(deferred.run_ids) == 1
    assert await worker.run(deferred) == [ActionRunStatus.SUCCEEDED]
    assert worker.ad.members[(JANA, ADVISORY)] == ADVISORY_REQUEST

    await run_reconciler(session, deferred)
    restored = await _membership(client, caller)
    assert restored["state"] == "active"
    assert isinstance(restored["provenance"], dict)
    assert restored["provenance"]["requestTicketId"] == ADVISORY_REQUEST
    assert isinstance(restored["temporaryRemoval"], dict)
    assert restored["temporaryRemoval"]["restoredAt"] is not None
    assert await _member_edge(session) == 1

    removal, revert = await _both_events_reach_the_incidents_feed(client, caller, session)
    await _one_audit_record_each_in_an_intact_chain(session, (removal, revert))


async def test_a_rejected_removal_keeps_the_membership(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    caller.use("avogel")
    response = await client.post(
        "/identity/temporary-removals",
        json={"ticketId": INCIDENT, "userId": JANA, "groupIds": [ADVISORY], "reason": "x"},
    )
    run_id = response.json()["runs"][0]["run"]["id"]
    caller.use("skaufmann")
    decided = await client.post(
        f"/identity/action-runs/{run_id}/decision", json={"decision": "reject", "note": "No"}
    )
    assert decided.json()["run"]["status"] == "rejected"
    await run_reconciler(session, deferred)
    membership = await _membership(client, caller)
    assert membership["state"] == "active"
    assert isinstance(membership["temporaryRemoval"], dict)
    assert membership["temporaryRemoval"]["cancelled"] is True
    await _resolve_incident(client, caller)
    await run_reconciler(session, deferred)
    assert deferred.run_ids == []


async def test_a_removal_still_waiting_when_the_incident_is_resolved_is_cancelled(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    caller.use("avogel")
    response = await client.post(
        "/identity/temporary-removals",
        json={"ticketId": INCIDENT, "userId": JANA, "groupIds": [ADVISORY], "reason": "x"},
    )
    run_id = response.json()["runs"][0]["run"]["id"]
    await _resolve_incident(client, caller)
    await run_reconciler(session, deferred)
    membership = await _membership(client, caller)
    assert membership["state"] == "active"
    caller.use("aweber")
    runs = (await client.get(f"/identity/tickets/{INCIDENT}/action-runs")).json()
    assert [(r["run"]["id"], r["run"]["status"]) for r in runs] == [(run_id, "cancelled")]
    reverted = await session.scalar(
        select(OutboxEvent).where(OutboxEvent.event_type == "identity.temporary_removal_reverted")
    )
    assert reverted is not None
    assert reverted.payload["cancelledMembershipIds"] == [MEMBERSHIP]
