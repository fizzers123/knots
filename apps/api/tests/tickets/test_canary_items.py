"""Canary test items readable for the people who watch them (decision G3, GP-006).

A canary item as KNOTS makes it: ``testing`` (system scope), in ``knots-canary``, its
signal ``testing`` and registered by a canary run (the database trigger of migration 0015
checks the registration, so the signal is inserted as ``app_rw``, not as the owner).

- ``soc_lead`` (activated) and ``auditor`` read it, only with "Show test items", in any
  queue and in ``listTickets``; it never counts in a queue;
- every other role, ``platform_admin`` included, gets 404 and no list entry, with or
  without the switch; an analyst's eligible but not activated SOC lead role gives nothing;
- nobody changes it: comment, update, transition, assignment, watch, tag, decision;
- LR-1: a look-alike alert (canary names, no registration) and forged test markers (the
  tag and the team without a registered signal) never become readable through the rule.
"""

import uuid
from collections.abc import Sequence

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.content_tests import CANARY_TEAM_ID, CanaryRunStatus, CanaryTrigger
from vibesoar_contracts.enums import Classification, Priority, Role, TicketType
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.tags import TESTING_TAG, TagKind
from vibesoar_db.models import AutomationRule, CanaryRun, Signal, Tag, Ticket, TicketTag
from vibesoar_db.rls import SYSTEM_SCOPE_SQL

from .conftest import NOW, Caller, make_principal, outbox_count

CANARY_ITEM = "SEC-INC-90001"
LOOKALIKE = "SEC-INC-90002"
FORGED = "SEC-INC-90003"
UNSIGNALLED = "SEC-INC-90004"
CANARY_ENTITIES = ["device:canary-xdr-01", "ip:198.51.100.250", "user:canary-xdr"]
DROP_SYSTEM_SCOPE = text("SELECT set_config('vibesoar.system_scope', '', true)")

LEAD = make_principal(
    "pfrei", Role.SOC_LEAD, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
)
"""P. Frei after **Activate SOC lead** (her groups stay her groups)."""
AS_L2 = make_principal(
    "pfrei", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
)
"""The same person working as SOC L2: SOC lead is eligible, not activated."""
AUDITOR = make_principal("aweber", Role.AUDITOR, clearance=Classification.CID)
NON_READERS: dict[str, Principal] = {
    "analyst_l1": make_principal(
        "lmeier", Role.ANALYST_L1, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "analyst_l2": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "pfrei_as_l2": AS_L2,
    "incident_responder": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
    ),
    "approver": make_principal(
        "msteiner", Role.APPROVER, groups=("network-security",), clearance=Classification.CID
    ),
    "platform_admin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "employee": make_principal("jmeier", Role.EMPLOYEE),
}


async def _as_owner(session: AsyncSession, rows: Sequence[object]) -> None:
    """Rows only KNOTS' canary runner writes (the run with its registration)."""
    await session.execute(text("RESET ROLE"))
    try:
        session.add_all(rows)
        await session.flush()
    finally:
        await session.execute(text("SET LOCAL ROLE app_rw"))


async def _item(
    session: AsyncSession,
    ticket_id: str,
    *,
    team: str = CANARY_TEAM_ID,
    tagged: bool = True,
    signal: Signal | None = None,
) -> None:
    """A work item as a system writer leaves it (``app_rw`` in system scope)."""
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        session.add(
            Ticket(
                id=ticket_id,
                type=TicketType.INCIDENT,
                title="KNOTS canary: synthetic credential theft",
                state="resolved",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id=team,
                created_at=NOW,
            )
        )
        await session.flush()
        if tagged:
            session.add(TicketTag(ticket_id=ticket_id, tag_id=TESTING_TAG))
        if signal is not None:
            session.add(signal)
        await session.flush()
    finally:
        await session.execute(DROP_SYSTEM_SCOPE)


def _signal(ticket_id: str, *, testing: bool, reason: str | None = None) -> Signal:
    return Signal(
        id=uuid.uuid4(),
        source_id="defender-xdr",
        external_id=f"canary-xdr-{ticket_id}",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.HIGH,
        title="KNOTS canary: synthetic credential theft",
        observed_at=NOW,
        entity_refs=CANARY_ENTITIES,
        ticket_id=ticket_id,
        disposition=SignalDisposition.CORRELATED,
        classification=Classification.INTERNAL,
        testing=testing,
        integrity_reason=reason,
    )


@pytest.fixture
async def world(session: AsyncSession) -> None:
    """One canary item, a look-alike real alert in SOC L2, and two forged test items.

    LR-1: the look-alike is a laptop renamed like a canary; the intake made its alert real
    and flagged it. LT-C5: ``FORGED`` is someone with ``app_rw`` forging the tag and the
    team, but not a registration."""
    registered = _signal(CANARY_ITEM, testing=True)
    await _as_owner(
        session,
        [
            AutomationRule(
                id="isolate-critical-edr",
                name="Isolate",
                trigger={},
                playbook_id="isolate",
                requires_approval=False,
            ),
            Tag(id="third-party", label="Third party", kind=TagKind.TEAM),
        ],
    )
    await _as_owner(
        session,
        [
            CanaryRun(
                automation_id="isolate-critical-edr",
                trigger=CanaryTrigger.SCHEDULE,
                status=CanaryRunStatus.PASSED,
                started_at=NOW,
                ended_at=NOW,
                steps=[{"name": "event_injected", "status": "passed", "durationMs": 5}],
                registered_signal_ids=[str(registered.id)],
                canary_entity_ids=CANARY_ENTITIES,
            )
        ],
    )
    await _item(session, CANARY_ITEM, signal=registered)
    await _item(
        session,
        LOOKALIKE,
        team="soc-l2",
        tagged=False,
        signal=_signal(LOOKALIKE, testing=False, reason="canary_impersonation"),
    )
    await _item(
        session, FORGED, signal=_signal(FORGED, testing=False, reason="canary_impersonation")
    )
    await _item(session, UNSIGNALLED)


async def _ids(client: httpx.AsyncClient, path: str, **params: str) -> set[str]:
    response = await client.get(path, params={"status": "all", **params})
    assert response.status_code == 200, response.text
    return {item["id"] for item in response.json()["items"]}


TEST_ITEMS = {CANARY_ITEM, FORGED, UNSIGNALLED}


@pytest.mark.usefixtures("world")
@pytest.mark.parametrize("who", ["soc_lead", "auditor"])
async def test_readers_see_the_canary_item_only_with_show_test_items(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    caller.principal = LEAD if who == "soc_lead" else AUDITOR
    shown = {"includeTesting": "true"}
    assert CANARY_ITEM not in await _ids(client, "/tickets")
    assert CANARY_ITEM in await _ids(client, "/tickets", **shown)
    assert CANARY_ITEM in await _ids(client, "/tickets", **shown, tag=TESTING_TAG)
    queues = (await client.get("/queues")).json()
    assert CANARY_TEAM_ID not in {q["id"] for q in queues}
    for queue in queues:
        path = f"/queues/{queue['id']}/tickets"
        assert CANARY_ITEM not in await _ids(client, path), queue["id"]
        assert CANARY_ITEM in await _ids(client, path, **shown), queue["id"]
    detail = await client.get(f"/tickets/{CANARY_ITEM}")
    assert detail.status_code == 200
    assert detail.json()["tags"] == [TESTING_TAG]
    assert detail.json()["assignmentGroupId"] == CANARY_TEAM_ID
    assert (await client.get(f"/tickets/{CANARY_ITEM}/activity")).status_code == 200


@pytest.mark.usefixtures("world")
async def test_a_canary_item_never_counts_in_a_queue(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = LEAD
    queues = (await client.get("/queues")).json()
    counted = {q["id"]: q["count"] for q in queues}
    for queue in queues:
        listed = await _ids(client, f"/queues/{queue['id']}/tickets", status="open")
        assert counted[queue["id"]] == len(listed), queue["id"]


@pytest.mark.usefixtures("world")
async def test_the_canary_item_respects_the_other_filters(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = LEAD
    shown = {"includeTesting": "true"}
    assert CANARY_ITEM not in await _ids(client, "/queues/soc-l2/tickets", **shown, type="problem")
    open_only = await client.get("/tickets", params={**shown, "status": "open"})
    assert CANARY_ITEM not in {i["id"] for i in open_only.json()["items"]}


@pytest.mark.usefixtures("world")
@pytest.mark.parametrize("who", sorted(NON_READERS))
async def test_no_other_role_reads_a_canary_item(
    client: httpx.AsyncClient, caller: Caller, who: str
) -> None:
    """Analysts L1 and L2 (P. Frei too while she works as SOC L2), incident responders,
    approvers, platform admins and employees: 404, and no list shows it, with or without
    "Show test items"."""
    caller.principal = NON_READERS[who]
    assert (await client.get(f"/tickets/{CANARY_ITEM}")).status_code == 404
    assert (await client.get(f"/tickets/{CANARY_ITEM}/activity")).status_code == 404
    queues = (await client.get("/queues")).json()
    for params in ({}, {"includeTesting": "true"}):
        listed = await client.get("/tickets", params={"status": "all", **params})
        if listed.status_code == 200:
            assert not TEST_ITEMS & {i["id"] for i in listed.json()["items"]}
        for queue in queues:
            found = await _ids(client, f"/queues/{queue['id']}/tickets", **params)
            assert not TEST_ITEMS & found, (who, queue["id"])


@pytest.mark.usefixtures("world")
@pytest.mark.parametrize("who", ["soc_lead", "auditor"])
async def test_nobody_changes_a_canary_item(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, who: str
) -> None:
    caller.principal = LEAD if who == "soc_lead" else AUDITOR
    path = f"/tickets/{CANARY_ITEM}"
    attempts = [
        client.post(f"{path}/comments", json={"textMd": "Looks fine"}),
        client.patch(path, json={"priority": "low"}),
        client.post(f"{path}/transitions", json={"toState": "in_progress"}),
        client.post(f"{path}/assignment", json={"assigneeId": "pfrei"}),
        client.put(f"{path}/watch"),
        client.post(f"{path}/tags", json={"tagId": "third-party"}),
        client.post(f"{path}/decision", json={"decision": "approve"}),
        client.post(f"{path}/children", json={"type": "problem", "title": "x"}),
    ]
    before = await outbox_count(session)
    for attempt in attempts:
        response = await attempt
        assert response.status_code in (403, 404, 409, 422), response.text
    assert await outbox_count(session) == before
    detail = (await client.get(path)).json()
    assert detail["priority"] == "high"
    assert detail["state"] == "resolved"
    assert detail["assigneeId"] is None
    assert detail["tags"] == [TESTING_TAG]
    assert detail["watching"] is False


@pytest.mark.usefixtures("world")
async def test_a_lookalike_alert_stays_with_those_who_read_real_alerts(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The real alert on a host named like a canary is in SOC L2's queue, for its team,
    and nowhere else: the rule for canary items never opens it to a SOC lead outside the
    team or to a platform admin."""
    lead_elsewhere = make_principal(
        "pfrei", Role.SOC_LEAD, groups=("soc-leads",), clearance=Classification.CONFIDENTIAL
    )
    for outsider in (lead_elsewhere, NON_READERS["platform_admin"]):
        caller.principal = outsider
        assert (await client.get(f"/tickets/{LOOKALIKE}")).status_code == 404
        assert LOOKALIKE not in await _ids(client, "/tickets", includeTesting="true")
    caller.principal = NON_READERS["analyst_l2"]
    assert (await client.get(f"/tickets/{LOOKALIKE}")).status_code == 200
    assert LOOKALIKE in await _ids(client, "/queues/soc-l2/tickets")
    assert LOOKALIKE in await _ids(client, "/queues/soc-l2/tickets", includeTesting="true")
    comment = await client.post(f"/tickets/{LOOKALIKE}/comments", json={"textMd": "Real."})
    assert comment.status_code == 201


@pytest.mark.usefixtures("world")
async def test_forged_test_markers_open_nothing(client: httpx.AsyncClient, caller: Caller) -> None:
    """The tag and the team without a registered signal (forged in SQL, LT-C5), or without
    any signal: no canary item, so the SOC lead outside the team does not read it. The
    auditor reads it as any work item (and the integrity sweep reports it)."""
    caller.principal = LEAD
    for ticket_id in (FORGED, UNSIGNALLED):
        assert (await client.get(f"/tickets/{ticket_id}")).status_code == 404
    listed = await _ids(client, "/tickets", includeTesting="true")
    assert not {FORGED, UNSIGNALLED} & listed
    assert CANARY_ITEM in listed
    caller.principal = AUDITOR
    for ticket_id in (FORGED, UNSIGNALLED):
        assert (await client.get(f"/tickets/{ticket_id}")).status_code == 200
