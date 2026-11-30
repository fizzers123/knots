"""KN-011: sort, filter, closed items, involvement, watchers and the requester view.

Extra rows are inserted as the database owner, then the transaction switches back to
``app_rw``, so every request still runs under row level security.
"""

from datetime import UTC, datetime
from typing import Final

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    Priority,
    Role,
    SortOrder,
    TicketSort,
    TicketType,
)
from vibesoar_contracts.tickets import Ticket as TicketModel
from vibesoar_db.models import (
    ActivityEntry,
    Approval,
    AuditRecord,
    Notification,
    Ticket,
    TicketWatcher,
    User,
)
from vibesoar_policy import CID_MASK

from .conftest import (
    CID_INCIDENT,
    FW_REQ,
    INCIDENT,
    Caller,
    make_principal,
    outbox_count,
    outbox_since,
)

T: Final = {
    "critical_vul": "SEC-VUL-1001",
    "low_vul": "SEC-VUL-1002",
    "resolved_vul": "SEC-VUL-1003",
    "new_incident": "SEC-INC-1004",
    "problem": "SEC-PRB-1005",
    "closed_hunt": "SEC-HUN-1006",
    "cid_due": "SEC-INC-1007",
    "cid_elsewhere": "SEC-INC-1008",
    "confidential": "SEC-INC-1009",
    "mentioned": "SEC-INC-1010",
}
"""The work items of SOC L2 unless named otherwise. ``cid_due`` is CID with a masked due date
and assignee: never sorted or filtered by them for a reader without need-to-know.
``cid_elsewhere`` is CID of another team; rkeller watches it and is mentioned on it.
``confidential`` is watched by lmeier (internal clearance). ``mentioned`` is an internal
ticket on which lmeier was mentioned."""
REPORT: Final = "SEC-RPT-1011"
"""Raised by emp1, worked by rkeller in SOC L2."""
ACCESS: Final = "ACC-REQ-1012"
"""Raised by emp2 for emp1, routed to droth then owner1."""
OTHER_REPORT: Final = "SEC-RPT-1013"
"""Raised by emp2; emp1 is mentioned on it (mentions do not name an employee)."""
CONFIDENTIAL_REPORT: Final = "SEC-RPT-1014"
"""Raised by emp1 but classified confidential: above any employee's cap."""

EMP1 = make_principal("emp1", Role.EMPLOYEE)
EMP2 = make_principal("emp2", Role.EMPLOYEE)
DROTH = make_principal("droth", Role.EMPLOYEE)
OWNER1 = make_principal("owner1", Role.EMPLOYEE)
WATCHED = "SVC-REQ-9001"
"""A service request of Network Security that lmeier watches."""
LMEIER_ALONE = make_principal("lmeier", Role.ANALYST_L1)
"""lmeier without a team: only involvement lets her read anything."""


def _at(month: int, day: int, hour: int = 8) -> datetime:
    return datetime(2026, month, day, hour, tzinfo=UTC)


def _ticket(
    ticket_id: str,
    ticket_type: TicketType,
    state: str,
    priority: Priority,
    created: datetime,
    *,
    classification: Classification = Classification.INTERNAL,
    group: str = "soc-l2",
    **extra: object,
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title=extra.pop("title", f"Work item {ticket_id}"),
        state=state,
        priority=priority,
        classification=classification,
        assignment_group_id=group,
        created_at=created,
        **extra,
    )


@pytest.fixture
async def lists(session: AsyncSession) -> None:
    """The work items of ``T`` and the employees' items, with directory roles as the
    identity reconciler keeps them (for mention recipients)."""
    await session.execute(text("SET LOCAL ROLE NONE"))
    session.add_all(
        User(id=u, display_name=u.capitalize(), roles=["employee"])
        for u in ("emp1", "emp2", "droth", "owner1")
    )
    for user_id, role in (
        ("rkeller", "analyst_l2"),
        ("skaufmann", "incident_responder"),
        ("lmeier", "analyst_l1"),
    ):
        await session.execute(
            text("UPDATE users SET roles = ARRAY[:r]::varchar[] WHERE id = :i"),
            {"r": role, "i": user_id},
        )
    await session.flush()
    session.add_all(
        [
            _ticket(T["critical_vul"], TicketType.VULNERABILITY, "open", Priority.CRITICAL,
                    _at(10, 21), due_at=_at(11, 5), updated_at=_at(10, 28)),
            _ticket(T["low_vul"], TicketType.VULNERABILITY, "in_progress", Priority.LOW,
                    _at(10, 22), updated_at=_at(10, 27)),
            _ticket(T["resolved_vul"], TicketType.VULNERABILITY, "resolved", Priority.MEDIUM,
                    _at(10, 23), due_at=_at(11, 1), updated_at=_at(10, 29)),
            _ticket(T["new_incident"], TicketType.INCIDENT, "new", Priority.HIGH, _at(10, 24),
                    title="Phishing ZIP 100% opened"),
            _ticket(T["problem"], TicketType.PROBLEM, "open", Priority.MEDIUM, _at(10, 25),
                    due_at=_at(11, 1)),
            _ticket(T["closed_hunt"], TicketType.THREAT_HUNT, "closed", Priority.LOW,
                    _at(10, 26), updated_at=_at(10, 28)),
            _ticket(T["cid_due"], TicketType.INCIDENT, "new", Priority.HIGH, _at(10, 19),
                    classification=Classification.CID, cid_fields=["dueAt", "assigneeId"],
                    due_at=_at(11, 2), assignee_id="rkeller", title="Client Example Muster"),
            _ticket(T["cid_elsewhere"], TicketType.INCIDENT, "new", Priority.HIGH, _at(10, 18),
                    classification=Classification.CID, group="ciso-office"),
            _ticket(T["confidential"], TicketType.INCIDENT, "new", Priority.LOW, _at(10, 17),
                    classification=Classification.CONFIDENTIAL),
            _ticket(T["mentioned"], TicketType.INCIDENT, "new", Priority.LOW, _at(10, 16)),
            _ticket(REPORT, TicketType.SECURITY_REPORT, "new", Priority.MEDIUM, _at(10, 27),
                    requester_id="emp1", created_by="emp1", assignee_id="rkeller",
                    source="portal", title="I clicked a link"),
            _ticket(ACCESS, TicketType.ACCESS_REQUEST, "waiting_for_approval", Priority.MEDIUM,
                    _at(10, 27, 9), group="service-desk", requester_id="emp2",
                    created_by="emp2", requested_for_id="emp1", title="Payments viewer"),
            _ticket(OTHER_REPORT, TicketType.SECURITY_REPORT, "new", Priority.LOW,
                    _at(10, 27, 10), requester_id="emp2", created_by="emp2"),
            _ticket(CONFIDENTIAL_REPORT, TicketType.SECURITY_REPORT, "new", Priority.LOW,
                    _at(10, 27, 11), classification=Classification.CONFIDENTIAL,
                    requester_id="emp1", created_by="emp1"),
        ]
    )  # fmt: skip  # one line per group of arguments
    await session.flush()
    session.add_all(
        [
            TicketWatcher(ticket_id=T["cid_elsewhere"], user_id="rkeller"),
            TicketWatcher(ticket_id=T["confidential"], user_id="lmeier"),
            Notification(user_id="rkeller", kind="mention", ticket_id=T["cid_elsewhere"]),
            Notification(user_id="lmeier", kind="mention", ticket_id=T["mentioned"]),
            Notification(user_id="emp1", kind="mention", ticket_id=OTHER_REPORT),
            Approval(subject_type=ApprovalSubjectType.TICKET, subject_id=ACCESS, step=1,
                     requested_by="emp2", assigned_to="droth"),
            Approval(subject_type=ApprovalSubjectType.TICKET, subject_id=ACCESS, step=2,
                     requested_by="emp2", assigned_to="owner1"),
        ]
    )  # fmt: skip  # one line per group of arguments
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


type Params = list[tuple[str, str | int | float | bool | None]]


async def _list(
    client: httpx.AsyncClient, params: Params, path: str = "/tickets"
) -> dict[str, JsonValue]:
    response = await client.get(path, params=params)
    assert response.status_code == 200, response.text
    body = response.json()
    assert isinstance(body, dict)
    return body


async def _ids(client: httpx.AsyncClient, params: Params, path: str = "/tickets") -> list[str]:
    items = (await _list(client, params, path))["items"]
    assert isinstance(items, list)
    return [str(item["id"]) for item in items if isinstance(item, dict)]


async def _all_pages(
    client: httpx.AsyncClient, params: Params, path: str = "/tickets"
) -> list[str]:
    """Every page of the list; a list never counts beyond what it returns."""
    ids: list[str] = []
    cursor: str | None = None
    for _ in range(50):
        page = await _list(client, [*params, *([("cursor", cursor)] if cursor else [])], path)
        items = page["items"]
        assert isinstance(items, list)
        assert page["total"] is None
        ids += [str(i["id"]) for i in items if isinstance(i, dict)]
        cursor = page["nextCursor"] if isinstance(page["nextCursor"], str) else None
        if cursor is None:
            return ids
    raise AssertionError("pagination did not end")


_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _next_sla_due(item: dict[str, JsonValue]) -> str | None:
    """The earliest ``dueAt`` of the clocks without ``metAt`` (``slaDueAt``)."""
    clocks = item.get("sla")
    open_due = [
        datetime.fromisoformat(str(c["dueAt"]))
        for c in (clocks if isinstance(clocks, list) else [])
        if isinstance(c, dict) and c.get("metAt") is None
    ]
    return min(open_due).isoformat() if open_due else None


def _expected(items: list[dict[str, JsonValue]], sort: TicketSort, order: SortOrder) -> list[str]:
    """The order the contract promises, computed from the returned fields: sort key, then
    ID in the same direction, null keys last in both directions."""
    descending = order is SortOrder.DESC

    def value_of(item: dict[str, JsonValue]) -> JsonValue:
        if sort is TicketSort.SLA_DUE_AT:
            return _next_sla_due(item)
        return item[sort.value]

    def key(item: dict[str, JsonValue]) -> str | int:
        value = value_of(item)
        if sort is TicketSort.PRIORITY:
            return _RANK[str(value)]
        if sort in (
            TicketSort.CREATED_AT,
            TicketSort.UPDATED_AT,
            TicketSort.DUE_AT,
            TicketSort.SLA_DUE_AT,
        ):
            return datetime.fromisoformat(str(value)).astimezone(UTC).isoformat()
        return str(value)

    present = [i for i in items if value_of(i) is not None]
    missing = [i for i in items if value_of(i) is None]
    present.sort(key=lambda i: (key(i), str(i["id"])), reverse=descending)
    missing.sort(key=lambda i: str(i["id"]), reverse=descending)
    return [str(i["id"]) for i in [*present, *missing]]


@pytest.mark.usefixtures("lists")
@pytest.mark.parametrize("order", list(SortOrder))
@pytest.mark.parametrize("sort", list(TicketSort))
async def test_every_sort_pages_stably(
    client: httpx.AsyncClient, caller: Caller, sort: TicketSort, order: SortOrder
) -> None:
    """skaufmann (SOC L2, CID clearance) reads every SOC L2 ticket unmasked. Paging two and
    three at a time crosses ties (equal priorities, states, due dates) and nulls."""
    caller.use("skaufmann")
    base: Params = [("status", "all"), ("sort", sort.value), ("order", order.value)]
    whole = await _list(client, [*base, ("limit", 200)])
    items = whole["items"]
    assert isinstance(items, list)
    dicts = [i for i in items if isinstance(i, dict)]
    assert len(dicts) >= 10
    expected = _expected(dicts, sort, order)
    assert [str(i["id"]) for i in dicts] == expected
    assert await _all_pages(client, [*base, ("limit", 2)]) == expected
    assert await _all_pages(client, [*base, ("limit", 3)]) == expected


@pytest.mark.usefixtures("lists")
async def test_default_is_open_items_newest_first(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("skaufmann")
    assert await _ids(client, []) == await _ids(
        client, [("sort", "createdAt"), ("order", "desc"), ("status", "open")]
    )


@pytest.mark.usefixtures("lists")
async def test_cursor_of_another_sort_answers_422(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("skaufmann")
    page = await _list(client, [("limit", 1), ("sort", "priority")])
    cursor = page["nextCursor"]
    assert isinstance(cursor, str)
    for params in ([("sort", "dueAt")], [("sort", "priority"), ("order", "asc")]):
        response = await client.get("/tickets", params=[*params, ("cursor", cursor)])
        assert response.status_code == 422
        assert response.json()["details"]["field"] == "cursor"


FILTERS: list[tuple[str, Params, set[str]]] = [
    ("type", [("type", "vulnerability"), ("type", "problem")],
     {T["critical_vul"], T["low_vul"], T["resolved_vul"], T["problem"]}),
    ("state", [("state", "open"), ("state", "in_progress")],
     {T["critical_vul"], T["low_vul"], T["problem"], CID_INCIDENT}),
    ("priority", [("priority", "critical"), ("priority", "low")],
     {T["critical_vul"], T["low_vul"], T["closed_hunt"], T["confidential"], T["mentioned"],
      OTHER_REPORT, CONFIDENTIAL_REPORT}),
    ("classification", [("classification", "cid")], {CID_INCIDENT, T["cid_due"]}),
    ("assignee", [("assigneeId", "rkeller")], {INCIDENT, T["cid_due"], REPORT}),
    ("requester", [("requesterId", "emp1")], {REPORT, CONFIDENTIAL_REPORT}),
    ("q on the title, any case", [("q", "phishing zip")], {T["new_incident"]}),
    ("q on the id", [("q", "vul-100")], {T["critical_vul"], T["low_vul"], T["resolved_vul"]}),
    ("q is no pattern", [("q", "100%")], {T["new_incident"]}),
    ("q wildcards are literal", [("q", "__")], set()),
    ("created range, inclusive",
     [("createdFrom", "2026-10-21T08:00:00Z"), ("createdTo", "2026-10-23T08:00:00Z")],
     {T["critical_vul"], T["low_vul"], T["resolved_vul"]}),
    ("closed", [("status", "closed")], {T["resolved_vul"], T["closed_hunt"]}),
    ("parent", [("parentId", INCIDENT)], set()),
]  # fmt: skip  # one line per filter case


@pytest.mark.usefixtures("lists")
@pytest.mark.parametrize(("name", "params", "expected"), FILTERS, ids=[f[0] for f in FILTERS])
async def test_each_filter(
    client: httpx.AsyncClient, caller: Caller, name: str, params: Params, expected: set[str]
) -> None:
    """skaufmann (SOC L2, CID clearance) reads every SOC L2 ticket unmasked."""
    caller.use("skaufmann")
    status: Params = [] if any(k == "status" for k, _ in params) else [("status", "all")]
    found = await _all_pages(client, [*params, *status, ("limit", 2)])
    assert set(found) == expected, name
    assert len(found) == len(set(found))


@pytest.mark.usefixtures("lists")
async def test_team_filter_is_multi_value(client: httpx.AsyncClient, caller: Caller) -> None:
    """aweber, the auditor, reads every queue."""
    caller.use("aweber")
    found = await _ids(
        client,
        [("assignmentGroupId", "network-security"), ("assignmentGroupId", "service-desk"),
         ("status", "all")],
    )  # fmt: skip  # one line per group of arguments
    assert set(found) == {FW_REQ, ACCESS}


@pytest.mark.usefixtures("lists")
async def test_filters_combine_and_status_lists_closed_items(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """``closedAt`` is maintained by the database trigger."""
    caller.use("skaufmann")
    vulns: Params = [("type", "vulnerability")]
    assert set(await _ids(client, vulns)) == {T["critical_vul"], T["low_vul"]}
    assert set(await _ids(client, [*vulns, ("status", "closed")])) == {T["resolved_vul"]}
    assert len(await _ids(client, [*vulns, ("status", "all")])) == 3
    combined: Params = [*vulns, ("priority", "low"), ("status", "all")]
    assert await _ids(client, combined) == [T["low_vul"]]
    closed = (await _list(client, [*vulns, ("status", "closed")]))["items"]
    assert isinstance(closed, list)
    [resolved] = [TicketModel.model_validate(i) for i in closed]
    assert resolved.closed_at is not None


@pytest.mark.parametrize(
    "params",
    [
        [("q", "x")],
        [("createdFrom", "2026-10-23T00:00:00Z"), ("createdTo", "2026-10-21T00:00:00Z")],
        [("status", "done")],
        [("sort", "descriptionMd")],
        [("type", "unknown")],
        [("involved", "you")],
        [("limit", 0)],
        [("cursor", "e30")],
    ],
)
async def test_invalid_queries_answer_422(client: httpx.AsyncClient, params: Params) -> None:
    assert (await client.get("/tickets", params=params)).status_code == 422


def _by_id(page: dict[str, JsonValue]) -> dict[str, dict[str, JsonValue]]:
    items = page["items"]
    assert isinstance(items, list)
    return {str(i["id"]): i for i in items if isinstance(i, dict)}


@pytest.mark.usefixtures("lists")
async def test_cid_stays_masked_in_lists_and_cannot_be_probed(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """rkeller (SOC L2, confidential clearance) reads the CID tickets of SOC L2 masked. The
    masked title is not searchable, the ID is. A filter or sort on a masked field never
    matches, whatever the value. The same lists in the queues mask the same way. With
    need-to-know the same queries match."""
    caller.use("rkeller")
    page = await _list(client, [("status", "all"), ("limit", 200)])
    items = _by_id(page)
    assert items[CID_INCIDENT]["title"] == CID_MASK
    assert items[T["cid_due"]]["dueAt"] is None
    assert items[T["cid_due"]]["assigneeId"] is None
    named = items[T["cid_due"]]["maskedFields"]
    assert isinstance(named, list)
    assert {"dueAt", "assigneeId"} <= set(named)
    assert "Muster" not in str(page)
    assert await _ids(client, [("q", "Muster")]) == []
    assert await _ids(client, [("q", "Client statement")]) == []
    assert await _ids(client, [("q", "1007")]) == [T["cid_due"]]
    assert T["cid_due"] not in await _ids(client, [("assigneeId", "rkeller")])
    assert T["cid_due"] not in await _ids(client, [("sort", "dueAt")])
    assert T["cid_due"] in await _ids(client, [("sort", "priority")])
    queue = _by_id(await _list(client, [("status", "all")], "/queues/soc-l2/tickets"))
    assert queue[CID_INCIDENT]["title"] == CID_MASK
    caller.use("skaufmann")
    assert T["cid_due"] in await _ids(client, [("assigneeId", "rkeller")])
    assert await _ids(client, [("q", "Muster")]) == [T["cid_due"]]


@pytest.mark.usefixtures("lists")
async def test_involvement_never_lifts_the_classification_cap(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """rkeller watches and is mentioned on a CID ticket of another team; the watched CID
    ticket is not counted.

    lmeier without a team: neither a mention (internal ticket) nor a watch (confidential
    ticket) lets her read anything (security review M1, L1). GP-009 (a decided rule change,
    not a weakening): as SOC L1 she reads every firewall ticket, so FW-REQ-31402 is the one
    item of her list; nothing else is.
    """
    caller.use("rkeller")
    involved = await _ids(client, [("involved", "me")])
    assert set(involved) == {INCIDENT, REPORT}
    assert T["cid_due"] not in involved, "AN-085: its masked assignee takes no part"
    assert T["cid_elsewhere"] not in await _ids(client, [("status", "all"), ("limit", 200)])
    assert (await client.get(f"/tickets/{T['cid_elsewhere']}")).status_code == 404
    queues = {q["id"]: q["count"] for q in (await client.get("/queues")).json()}
    assert queues["involved"] == 2
    assert queues["watching"] == 0

    caller.principal = LMEIER_ALONE
    assert await _ids(client, [("involved", "me")]) == []
    assert await _ids(client, []) == [FW_REQ]
    assert (await client.get(f"/tickets/{T['mentioned']}")).status_code == 404
    assert (await client.get(f"/tickets/{T['confidential']}")).status_code == 404
    assert await _ids(client, [], "/queues/involved/tickets") == []
    queues = {q["id"]: q["count"] for q in (await client.get("/queues")).json()}
    assert (queues["involved"], queues["watching"]) == (0, 0)


@pytest.mark.usefixtures("lists")
async def test_a_watch_kept_after_leaving_the_team_grants_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """lmeier watches WATCHED while Network Security, her team, works it; moved out of the
    team, the watch row stays but grants nothing.

    GP-009 changed the subject: the SOC reads every firewall ticket, so FW-REQ-31402 would
    stay readable after leaving the team; a service request of Network Security is watched
    instead. The assertions are the same as before.
    """
    await session.execute(text("SET LOCAL ROLE NONE"))
    session.add(
        _ticket(WATCHED, TicketType.SERVICE_REQUEST, "open", Priority.LOW, _at(10, 15),
                group="network-security")
    )  # fmt: skip  # one line per group of arguments
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))
    caller.use("lmeier")
    assert (await client.put(f"/tickets/{WATCHED}/watch")).json()["watching"] is True
    assert await _ids(client, [], "/queues/watching/tickets") == [WATCHED]

    caller.principal = LMEIER_ALONE
    assert (await client.get(f"/tickets/{WATCHED}")).status_code == 404
    assert await _ids(client, [], "/queues/watching/tickets") == []
    assert await _ids(client, [("involved", "me")]) == []
    assert (await client.put(f"/tickets/{WATCHED}/watch")).status_code == 404
    assert (await client.delete(f"/tickets/{WATCHED}/watch")).status_code == 404
    await session.execute(text("SET LOCAL ROLE NONE"))
    kept = await session.scalar(
        select(func.count())
        .select_from(TicketWatcher)
        .where(TicketWatcher.ticket_id == WATCHED, TicketWatcher.user_id == "lmeier")
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))
    assert kept == 1


@pytest.mark.usefixtures("lists")
async def test_mentions_notify_only_people_who_can_already_read(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """rkeller (SOC L2) comments on ``T["mentioned"]``, an internal SOC L2 ticket. The
    fixture's earlier mention of lmeier still grants her nothing."""
    caller.use("rkeller")
    response = await client.post(
        f"/tickets/{T['mentioned']}/comments",
        json={"textMd": "@skaufmann @lmeier @emp1 @nobody please look"},
    )
    assert response.status_code == 201
    assert response.headers["X-Mentions-Not-Notified"] == "3"
    assert set(
        await session.scalars(
            select(Notification.user_id).where(
                Notification.ticket_id == T["mentioned"], Notification.actor_id == "rkeller"
            )
        )
    ) == {"skaufmann"}
    caller.principal = LMEIER_ALONE
    assert (await client.get(f"/tickets/{T['mentioned']}")).status_code == 404


@pytest.mark.usefixtures("lists")
async def test_employee_lists_only_their_own_items(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = EMP1
    everything: Params = [("status", "all")]
    assert set(await _ids(client, [*everything, ("involved", "me")])) == {REPORT, ACCESS}
    assert set(await _ids(client, everything)) == {REPORT, ACCESS}
    assert set(await _ids(client, everything, "/queues/involved/tickets")) == {REPORT, ACCESS}
    assert await _ids(client, everything, "/queues/requested_by_me/tickets") == [REPORT]
    for other in (OTHER_REPORT, CONFIDENTIAL_REPORT, INCIDENT, FW_REQ):
        assert (await client.get(f"/tickets/{other}")).status_code == 404
    queues = {q["id"]: (q["kind"], q["count"]) for q in (await client.get("/queues")).json()}
    assert queues == {
        "approvals": ("approvals", 0),
        "involved": ("involved", 2),
        "requested_by_me": ("requested_by_me", 1),
        "watching": ("watching", 0),
    }
    assert (await client.get("/queues/soc-l2/tickets")).status_code == 404
    assert (await client.get("/queues/mine/tickets")).status_code == 404


@pytest.mark.usefixtures("lists")
async def test_employee_reads_the_requester_view(client: httpx.AsyncClient, caller: Caller) -> None:
    """rkeller works the report, but the requester view hides who. Neither the priority nor
    the team is the requester's to see (ADR 0012). Filters and sorts on hidden fields never
    match, so they cannot be used to probe them. Ticket-bound data outside the requester
    view answers 404. The analyst sees the full view of the same item."""
    caller.principal = EMP1
    response = await client.get(f"/tickets/{REPORT}")
    assert response.status_code == 200
    ticket = TicketModel.model_validate(response.json())
    assert (ticket.id, ticket.state, ticket.requester_id) == (REPORT, "new", "emp1")
    assert ticket.assignee_id is None
    assert (ticket.source, ticket.parent_id, ticket.sla, ticket.sla_policy_id) == (
        None,
        None,
        [],
        None,
    )
    assert (ticket.priority, ticket.assignment_group_id) == (None, None)
    listed = _by_id(await _list(client, []))
    assert listed[REPORT]["assigneeId"] is None
    assert (listed[REPORT]["priority"], listed[REPORT]["assignmentGroupId"]) == (None, None)
    assert await _ids(client, [("assigneeId", "rkeller")]) == []
    assert await _ids(client, [("priority", "medium")]) == []
    assert await _ids(client, [("assignmentGroupId", "soc-l1")]) == []
    assert await _ids(client, [("sort", "priority")]) == []
    for path in ("context", "children"):
        assert (await client.get(f"/tickets/{REPORT}/{path}")).status_code == 404
    transition = await client.post(f"/tickets/{REPORT}/transitions", json={"toState": "triage"})
    assert transition.status_code == 404
    assign = await client.post(f"/tickets/{REPORT}/assignment", json={"assigneeId": "emp1"})
    assert assign.status_code == 404
    caller.use("rkeller")
    full = (await client.get(f"/tickets/{REPORT}")).json()
    assert full["assigneeId"] == "rkeller"
    assert full["priority"] is not None
    assert full["assignmentGroupId"] is not None


@pytest.mark.usefixtures("lists")
async def test_requester_view_hides_internal_notes(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Staff stay anonymous in the requester view (rendered as "Security team"). Editing an
    internal note is not even found. A requester's reply is always requester-visible,
    notifies nobody and keeps the requester's own name. Another person's item has no feed
    for the employee."""
    caller.use("rkeller")
    internal = await client.post(
        f"/tickets/{REPORT}/comments", json={"textMd": "Internal: the link was phishing"}
    )
    assert internal.status_code == 201
    assert internal.json()["visibility"] == "internal"
    reply = await client.post(
        f"/tickets/{REPORT}/comments",
        json={"textMd": "We are looking into it", "visibility": "requester"},
    )
    assert reply.json()["visibility"] == "requester"
    moved = await client.post(f"/tickets/{REPORT}/transitions", json={"toState": "triage"})
    assert moved.status_code == 200
    await client.post(f"/tickets/{REPORT}/assignment", json={"assigneeId": "skaufmann"})
    await process_pending(session, limit=1000)

    caller.principal = EMP1
    feed = (await client.get(f"/tickets/{REPORT}/activity")).json()
    texts = sorted(e["textMd"] for e in feed["items"])
    assert texts == ["The state changed from new to triage", "We are looking into it"]
    assert all(e["actorId"] is None for e in feed["items"])
    assert "Rkeller" not in str(feed)
    assert feed["total"] == 2
    assert all(e["entityRef"] is None and e["eventRef"] is None for e in feed["items"])
    assert "phishing" not in str(feed)
    comments = await client.get(f"/tickets/{REPORT}/activity", params={"filter": "comments"})
    assert [e["textMd"] for e in comments.json()["items"]] == ["We are looking into it"]
    edit = await client.patch(
        f"/tickets/{REPORT}/comments/{internal.json()['id']}", json={"textMd": "x"}
    )
    assert edit.status_code == 404

    before = await session.scalar(select(func.count()).select_from(Notification))
    mine = await client.post(
        f"/tickets/{REPORT}/comments", json={"textMd": "Thanks @rkeller", "visibility": "internal"}
    )
    assert mine.status_code == 201
    assert mine.json()["visibility"] == "requester"
    assert mine.json()["actorId"] == "emp1"
    assert mine.headers["X-Mentions-Not-Notified"] == "1"
    assert await session.scalar(select(func.count()).select_from(Notification)) == before

    assert (await client.get(f"/tickets/{OTHER_REPORT}/activity")).status_code == 404
    assert (
        await client.post(f"/tickets/{OTHER_REPORT}/comments", json={"textMd": "hello"})
    ).status_code == 404

    caller.use("rkeller")
    full = (await client.get(f"/tickets/{REPORT}/activity")).json()
    assert {e["textMd"] for e in full["items"]} >= {
        "Internal: the link was phishing",
        "We are looking into it",
        "Thanks @rkeller",
    }


@pytest.mark.usefixtures("lists")
async def test_requester_view_hides_who_filed_it_for_them(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """emp2 filed the access request as its requester, so emp1 sees it; once someone else
    is its creator, the requester view hides who."""
    caller.principal = EMP1
    assert (await client.get(f"/tickets/{REPORT}")).json()["createdBy"] == "emp1"
    assert (await client.get(f"/tickets/{ACCESS}")).json()["createdBy"] == "emp2"
    await session.execute(text("SET LOCAL ROLE NONE"))
    await session.execute(
        text("UPDATE tickets SET created_by = 'rkeller' WHERE id = :i"), {"i": ACCESS}
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))
    filed = (await client.get(f"/tickets/{ACCESS}")).json()
    assert (filed["createdBy"], filed["requesterId"]) == (None, "emp2")
    caller.use("aweber")
    assert (await client.get(f"/tickets/{ACCESS}")).json()["createdBy"] == "rkeller"


@pytest.mark.usefixtures("lists")
async def test_employee_with_a_reveal_grant_gets_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.principal = make_principal(
        "emp1", Role.EMPLOYEE, grants=frozenset({f"reveal:ticket:{T['mentioned']}"})
    )
    assert (await client.get(f"/tickets/{T['mentioned']}")).status_code == 404
    assert T["mentioned"] not in await _ids(client, [("status", "all")])
    assert set(await _ids(client, [("status", "all")])) == {REPORT, ACCESS}


@pytest.mark.usefixtures("lists")
async def test_watch_and_unwatch(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """lmeier (Network Security) works FW_REQ. Watching is idempotent: a second watch
    changes nothing and emits nothing. Watching is per caller."""
    caller.use("lmeier")
    path = f"/tickets/{FW_REQ}/watch"
    before = await outbox_count(session)
    watched = await client.put(path)
    assert watched.status_code == 200
    assert watched.json()["watching"] is True
    assert await outbox_count(session) == before + 1
    assert (await client.put(path)).json()["watching"] is True
    assert await outbox_count(session) == before + 1
    assert (await client.get(f"/tickets/{FW_REQ}")).json()["watching"] is True
    assert await _ids(client, [], "/queues/watching/tickets") == [FW_REQ]
    queues = {q["id"]: q["count"] for q in (await client.get("/queues")).json()}
    assert queues["watching"] == 1

    caller.use("msteiner")
    assert (await client.get(f"/tickets/{FW_REQ}")).json()["watching"] is False

    caller.use("lmeier")
    unwatched = await client.delete(path)
    assert unwatched.status_code == 200
    assert unwatched.json()["watching"] is False
    assert await outbox_count(session) == before + 2
    assert (await client.delete(path)).status_code == 200
    assert await outbox_count(session) == before + 2
    rows = await session.scalar(
        select(func.count()).select_from(TicketWatcher).where(TicketWatcher.ticket_id == FW_REQ)
    )
    assert rows == 0


async def _decide(client: httpx.AsyncClient, decision: str = "approve") -> httpx.Response:
    """Decide the routed access request (line manager, then service owner)."""
    return await client.post(f"/tickets/{ACCESS}/decision", json={"decision": decision})


@pytest.mark.usefixtures("lists")
async def test_routed_approvers_decide_in_order(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Line manager (droth, an employee), then service owner (owner1); nobody else.

    owner1's step 2 is not due before step 1. The person the access is for (emp1) never
    approves it, nor the requester (emp2). msteiner, an approver, reads waiting requests but
    was not routed; aweber, the auditor, reads it but never decides. droth reads the
    requester view, and one person decides one step. The pending rows are filled, not
    duplicated. One event per decision, and each becomes one activity entry and one audit
    record.
    """
    before = await outbox_count(session)
    caller.principal = OWNER1
    assert {q["id"]: q["count"] for q in (await client.get("/queues")).json()}["approvals"] == 0
    assert (await _decide(client)).status_code == 403
    caller.principal = EMP1
    assert (await _decide(client)).status_code == 403
    caller.principal = EMP2
    assert (await _decide(client)).json()["details"]["reason"] == "self_approval"
    caller.use("msteiner")
    assert (await _decide(client)).status_code == 403
    caller.use("aweber")
    assert (await _decide(client)).status_code == 403
    assert await outbox_count(session) == before

    caller.principal = DROTH
    assert await _ids(client, [], "/queues/approvals/tickets") == [ACCESS]
    read = await client.get(f"/tickets/{ACCESS}")
    assert read.status_code == 200
    assert read.json()["assigneeId"] is None
    first = await _decide(client)
    assert first.status_code == 200, first.text
    assert first.json()["state"] == "waiting_for_approval"
    assert (await _decide(client)).status_code == 403

    caller.principal = OWNER1
    second = await _decide(client)
    assert second.status_code == 200, second.text
    assert second.json()["state"] == "approved"

    rows = list(
        await session.scalars(
            select(Approval).where(Approval.subject_id == ACCESS).order_by(Approval.step)
        )
    )
    assert [(r.step, r.assigned_to, r.approver_id, r.decision) for r in rows] == [
        (1, "droth", "droth", ApprovalDecision.APPROVE),
        (2, "owner1", "owner1", ApprovalDecision.APPROVE),
    ]
    assert all(r.decided_at == caller.now for r in rows)

    events = await outbox_since(session, before)
    assert [(e.event_type, e.actor_id) for e in events] == [
        ("ticket.decided", "droth"),
        ("ticket.decided", "owner1"),
    ]
    assert await process_pending(session, limit=1000) >= len(events)
    await session.run_sync(lambda s: append_all(s))
    for event in events:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        assert (entries, records) == (1, 1)


@pytest.mark.usefixtures("lists")
async def test_assignees_who_did_not_decide_stop_being_named(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """owner1 is assigned to step 2 while the request waits. Once it is rejected, the
    undecided step 2 is no longer assigned, so owner1 is no longer named on it; who decided
    stays named. Even if a writer left the assignment in place, a request that no longer
    waits names nobody through it (read-time rule)."""
    caller.principal = OWNER1
    assert (await client.get(f"/tickets/{ACCESS}")).status_code == 200
    caller.principal = DROTH
    rejected = await _decide(client, "reject")
    assert rejected.json()["state"] == "rejected"
    rows = list(
        await session.scalars(
            select(Approval).where(Approval.subject_id == ACCESS).order_by(Approval.step)
        )
    )
    assert [(r.step, r.assigned_to, r.decision) for r in rows] == [
        (1, "droth", ApprovalDecision.REJECT),
        (2, None, None),
    ]
    caller.principal = OWNER1
    assert (await client.get(f"/tickets/{ACCESS}")).status_code == 404
    caller.principal = DROTH
    assert (await client.get(f"/tickets/{ACCESS}")).status_code == 200

    await session.execute(text("SET LOCAL ROLE NONE"))
    await session.execute(
        text("UPDATE approvals SET assigned_to = 'owner1' WHERE subject_id = :i AND step = 2"),
        {"i": ACCESS},
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))
    caller.principal = OWNER1
    assert (await client.get(f"/tickets/{ACCESS}")).status_code == 404


@pytest.mark.usefixtures("lists")
async def test_a_list_request_scans_a_bounded_number_of_rows(
    client: httpx.AsyncClient, caller: Caller, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each request examines at most two rows, yet paging still reaches every ticket, and
    every cursor points after a ticket that was returned. Rows that match in SQL but not for
    this caller end the list instead of being scanned without bound: no cursor after a row
    the caller may not see."""
    from vibesoar_api.tickets import service

    caller.use("skaufmann")
    expected = await _all_pages(client, [("status", "all"), ("limit", 200)])
    monkeypatch.setattr(service, "SCAN_BATCH", 1)
    monkeypatch.setattr(service, "LIST_MAX_BATCHES", 2)
    assert await _all_pages(client, [("status", "all"), ("limit", 5)]) == expected
    caller.use("rkeller")
    page = await _list(client, [("q", "Muster")])
    assert (page["items"], page["nextCursor"]) == ([], None)
