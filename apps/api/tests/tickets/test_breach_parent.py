"""AN-058: a DPO reads the parent incident of their team's breach, read only, CID masked.

ADR 0028 PD7 (``breach_parent``): the ticket loader fills ``Resource.breach_children``
with the team and assignee of each direct ``data_breach`` child (``service.breach_children``),
the lists know the same scope in SQL (``listing.reader_scope``), and row level security
returns a ``cid`` parent to the DPO masked (``authz.rls.masked_cid_ids``). Never a reveal,
never signals, never work, never a watch, and never a notification of the parent.

Under the demo's next ``rbac`` version (``config/rbac/next``). Everything is fictional.
"""

from collections.abc import Iterator

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import Notification, TicketWatcher, User
from vibesoar_db.models import Signal as SignalRow
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy import CID_MASK
from vibesoar_policy.active import use_attributes, use_policy

from .breach_parent_support import (
    DISCOVERED,
    DPO_CH,
    DPO_CH_CID,
    DPO_EU,
    breach,
    dpo_teams,
    incident,
    next_rbac,
    write,
)
from .conftest import CID_INCIDENT, INCIDENT, PRINCIPALS, Caller, outbox_count, outbox_since

PARENT = "SEC-INC-48310"
"""``confidential``, SOC L2; its breach ``SEC-PDB-48410`` is dpo-ch's."""
CID_PARENT = CID_INCIDENT
"""``cid`` (description), SOC L2; its breach ``SEC-PDB-48411`` is dpo-ch's."""
INTERNAL_PARENT = "SEC-INC-48316"
"""``internal``, SOC L2; its breach ``SEC-PDB-48416`` is dpo-ch's (mentions notify only here)."""
EU_PARENT = "SEC-INC-48311"
"""``cid``; its breach ``SEC-PDB-48412`` is dpo-eu's."""
GRANDPARENT = "SEC-INC-48312"
MIDDLE = "SEC-INC-48313"
"""``cid``, child of :data:`GRANDPARENT`; its breach ``SEC-PDB-48413`` is dpo-ch's."""
SIBLING = "SEC-INC-48314"
"""``cid``, also a child of :data:`GRANDPARENT`, no breach."""
LONE = "SEC-INC-48315"
"""``cid``, SOC L2, no breach."""

CID = Classification.CID
DPO_CH_PARENTS = {PARENT, CID_PARENT, INTERNAL_PARENT, MIDDLE}
"""The incidents dpo-ch reads: the direct parents of its breaches."""
ALL_INCIDENTS = DPO_CH_PARENTS | {INCIDENT, EU_PARENT, GRANDPARENT, SIBLING, LONE}


@pytest.fixture(autouse=True)
def analyst_rbac() -> Iterator[None]:
    rbac = next_rbac()
    with use_policy(rbac.policy), use_attributes(rbac.attributes):
        yield


@pytest.fixture(autouse=True)
async def breaches(session: AsyncSession) -> None:
    await dpo_teams(session)
    await write(
        session,
        incident(PARENT),
        incident(INTERNAL_PARENT, classification=Classification.INTERNAL),
        incident(EU_PARENT, classification=CID),
        incident(GRANDPARENT, classification=CID),
        incident(MIDDLE, classification=CID, parent=GRANDPARENT),
        incident(SIBLING, classification=CID, parent=GRANDPARENT),
        incident(LONE, classification=CID),
        breach("SEC-PDB-48410", PARENT),
        breach("SEC-PDB-48411", CID_PARENT),
        breach("SEC-PDB-48416", INTERNAL_PARENT),
        breach("SEC-PDB-48412", EU_PARENT, team="dpo-eu"),
        breach("SEC-PDB-48413", MIDDLE),
    )


async def _incidents(client: httpx.AsyncClient) -> set[str]:
    response = await client.get("/tickets", params={"type": "incident", "limit": 100})
    assert response.status_code == 200, response.text
    return {item["id"] for item in response.json()["items"]}


async def _readable(client: httpx.AsyncClient, ids: set[str]) -> set[str]:
    found: set[str] = set()
    for ticket_id in ids:
        response = await client.get(f"/tickets/{ticket_id}")
        assert response.status_code in {200, 404}, (ticket_id, response.text)
        if response.status_code == 200:
            found.add(ticket_id)
    return found


async def test_the_dpo_reads_their_breachs_cid_parent_masked_with_the_audit_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The read is audited only, never an activity entry."""
    caller.principal = DPO_CH
    before = await outbox_count(session)
    response = await client.get(f"/tickets/{CID_PARENT}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["title"], body["descriptionMd"]) == (CID_MASK, CID_MASK)
    assert "Client Example" not in response.text
    [read] = await outbox_since(session, before)
    assert (read.event_type, read.aggregate_id) == ("ticket.read", CID_PARENT)
    assert read.activity_processed_at is not None

    context = await client.get(f"/tickets/{CID_PARENT}/context")
    assert context.status_code == 200, context.text
    assert "muster@client.example" not in context.text
    assert "Example Muster" not in context.text
    activity = await client.get(f"/tickets/{CID_PARENT}/activity")
    assert activity.status_code == 200, activity.text
    assert "Client Example" not in activity.text


async def test_a_confidential_parent_is_read_without_cid_and_without_audit(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """No sensitive read without CID, so nothing is written."""
    caller.principal = DPO_CH
    before = await outbox_count(session)
    response = await client.get(f"/tickets/{PARENT}")
    assert response.status_code == 200, response.text
    assert response.json()["title"] == f"Incident {PARENT}"
    assert await outbox_since(session, before) == []


async def test_the_list_shows_exactly_what_a_single_read_shows(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = DPO_CH
    listed = await _incidents(client)
    assert listed == DPO_CH_PARENTS
    assert await _readable(client, ALL_INCIDENTS) == listed
    listed_masked = (
        await client.get("/tickets", params={"type": "incident", "q": "Incident"})
    ).json()["items"]
    assert CID_PARENT not in {t["id"] for t in listed_masked}, "a masked title never matches q"


async def test_the_dpo_reads_no_other_incident(client: httpx.AsyncClient, caller: Caller) -> None:
    """No breach, a grandparent, a sibling, another team's breach: all hidden (404, as for
    a ticket that does not exist)."""
    caller.principal = DPO_CH
    for ticket_id in (INCIDENT, LONE, GRANDPARENT, SIBLING, EU_PARENT):
        response = await client.get(f"/tickets/{ticket_id}")
        assert response.status_code == 404, ticket_id


async def test_a_dpo_of_the_other_team_is_refused_the_parent(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = DPO_EU
    for ticket_id in (PARENT, CID_PARENT, INTERNAL_PARENT, MIDDLE):
        response = await client.get(f"/tickets/{ticket_id}")
        assert response.status_code == 404, ticket_id
    assert await _incidents(client) == {EU_PARENT}
    own = (await client.get(f"/tickets/{EU_PARENT}")).json()
    assert own["descriptionMd"] == CID_MASK


async def test_a_dpo_with_cid_clearance_still_reveals_nothing_on_the_parent(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = DPO_CH_CID
    response = await client.get(f"/tickets/{CID_PARENT}")
    assert response.status_code == 200, response.text
    assert (response.json()["title"], response.json()["descriptionMd"]) == (CID_MASK, CID_MASK)
    context = await client.get(f"/tickets/{CID_PARENT}/context")
    assert "muster@client.example" not in context.text
    runs = await client.get(f"/tickets/{CID_PARENT}/action-runs")
    assert runs.status_code == 404, "run data is never shown on a masked read"


async def test_the_parent_is_read_only_for_the_dpo(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.principal = DPO_CH
    before = await outbox_count(session)
    attempts = [
        client.patch(f"/tickets/{PARENT}", json={"title": "Renamed"}),
        client.post(f"/tickets/{PARENT}/transitions", json={"toState": "resolved"}),
        client.post(f"/tickets/{PARENT}/assignment", json={"assigneeId": DPO_CH.user_id}),
        client.post(f"/tickets/{PARENT}/comments", json={"textMd": "A note from the DPO."}),
        client.post(
            f"/tickets/{PARENT}/children",
            json={
                "type": "problem",
                "title": "Follow-up",
                "priority": "medium",
                "classification": "confidential",
                "assignmentGroupId": "dpo-ch",
            },
        ),
    ]
    for attempt in attempts:
        response = await attempt
        assert response.status_code in {403, 422}, response.text
    assert await outbox_since(session, before) == []
    assert (await client.get(f"/tickets/{PARENT}")).json()["title"] == f"Incident {PARENT}"


async def test_the_dpo_cannot_watch_the_parent(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.principal = DPO_CH
    before = await outbox_count(session)
    response = await client.put(f"/tickets/{PARENT}/watch")
    assert response.status_code == 403, response.text
    assert response.json()["details"]["reason"] == "breach_parent_read_only"
    assert await outbox_since(session, before) == []
    watchers = await session.scalar(
        select(func.count()).select_from(TicketWatcher).where(TicketWatcher.ticket_id == PARENT)
    )
    assert watchers == 0
    soc_analyst_of_the_incident = PRINCIPALS["rkeller"]
    caller.principal = soc_analyst_of_the_incident
    assert (await client.put(f"/tickets/{PARENT}/watch")).status_code == 200


@pytest.mark.parametrize(
    ("who", "allowed", "reason"),
    [
        ("dpo", False, "breach_parent_read_only"),
        ("rkeller", True, None),
        ("aweber", False, "no_rule"),
    ],
)
async def test_may_watch_on_the_read_is_what_the_watch_route_answers(
    client: httpx.AsyncClient, caller: Caller, who: str, allowed: bool, reason: str | None
) -> None:
    """AN-063: ``mayWatch`` of the ticket read is the watch route's own rule
    (``service.may_watch``): the DPO reading the parent only as their breach's parent, the
    SOC analyst of the incident's team, and internal audit (no ``ticket.watch``)."""
    caller.principal = DPO_CH if who == "dpo" else PRINCIPALS[who]
    read = await client.get(f"/tickets/{PARENT}")
    assert read.status_code == 200, read.text
    assert read.json()["mayWatch"] is allowed
    listed = await client.get("/tickets", params={"type": "incident", "limit": 100})
    assert listed.status_code == 200, listed.text
    [row] = [t for t in listed.json()["items"] if t["id"] == PARENT]
    assert row["mayWatch"] is allowed
    watch = await client.put(f"/tickets/{PARENT}/watch")
    if allowed:
        assert watch.status_code == 200, watch.text
        assert watch.json()["watching"] is True
        assert watch.json()["mayWatch"] is True
    else:
        assert watch.status_code == 403, watch.text
        assert watch.json()["details"]["reason"] == reason


async def test_no_notification_of_the_parent_reaches_the_dpo(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Mentions, assignment and subscriptions (a watch) are the paths that notify a person
    of a ticket; none of them reaches the DPO for a parent they read only."""
    await apply_system_scope(session)
    colleague = await session.get(User, "skaufmann")
    assert colleague is not None
    colleague.roles = [Role.INCIDENT_RESPONDER.value]
    await session.flush()
    caller.principal = PRINCIPALS["rkeller"]
    mention = await client.post(
        f"/tickets/{INTERNAL_PARENT}/comments",
        json={"textMd": "@dpo-ch-1 and @skaufmann please have a look."},
    )
    assert mention.status_code == 201, mention.text
    assign = await client.post(
        f"/tickets/{INTERNAL_PARENT}/assignment", json={"assigneeId": DPO_CH.user_id}
    )
    assert assign.status_code == 422, "the DPO is no member of SOC L2"
    caller.principal = DPO_CH
    watch = await client.put(f"/tickets/{INTERNAL_PARENT}/watch")
    assert watch.status_code == 403, watch.text
    await apply_system_scope(session)
    notified = await session.scalar(
        select(func.count()).select_from(Notification).where(Notification.user_id == DPO_CH.user_id)
    )
    assert notified == 0
    control = await session.scalar(
        select(func.count())
        .select_from(Notification)
        .where(Notification.user_id == "skaufmann", Notification.ticket_id == INTERNAL_PARENT)
    )
    assert control == 1, "the SOC colleague who reads it is notified"


async def test_the_parents_signals_stay_hidden_from_the_dpo(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await apply_system_scope(session)
    signal = SignalRow(
        source_id="defender-endpoint",
        external_id="da-an058-1",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.HIGH,
        title="Credential stealer",
        observed_at=DISCOVERED,
        ticket_id=PARENT,
        disposition=SignalDisposition.CORRELATED,
        classification=Classification.CONFIDENTIAL,
    )
    session.add(signal)
    await session.flush()
    caller.principal = PRINCIPALS["rkeller"]
    assert (await client.get(f"/signals/{signal.id}")).status_code == 200
    caller.principal = DPO_CH
    assert (await client.get(f"/signals/{signal.id}")).status_code in {403, 404}
    listed = await client.get("/signals")
    if listed.status_code == 200:
        assert str(signal.id) not in listed.text
    else:
        assert listed.status_code == 403
