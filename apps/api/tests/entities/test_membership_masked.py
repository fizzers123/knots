"""AN-118: the graph withholds what the identity answer withholds of a membership.

J. Meier's finance membership was granted by a ``cid`` access request, has a pending change
of another ``cid`` request and was taken out for a while by a ``cid`` incident; all three
mask their dates and texts. A cleared reader (``cid.reveal`` on every ticket) gets the
answer they got before the tickets were reclassified, byte for byte. An uncleared reader
(a read grant without ``cid.reveal``, or a clearance below the tickets) gets ``null`` or
the marker, named in ``maskedFields``, through ``getEntity``, the neighbourhood and
``getEntityProvenance``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol

import httpx
import pytest
from sqlalchemy import Connection, event, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.store import (
    Operation,
    Pending,
    StoredMembership,
    StoredRemoval,
    StoredReview,
    dump,
)
from vibesoar_contracts.entities import Entity, EntityMaskedField, Neighbourhood, Provenance
from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind, Priority, TicketType
from vibesoar_contracts.identity import Directory, MembershipState, ReviewDecision
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import AuditRecord, Edge, Ticket
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_policy import CID_MASK

pytestmark = pytest.mark.usefixtures("demo")

GROUP: Final = "finance-staff"
USER: Final = "jmeier"
MEMBERSHIP: Final = f"group:{GROUP}:member:{USER}"
REQUEST: Final = "ACC-REQ-30101"
PENDING: Final = "ACC-REQ-30102"
REVIEW: Final = "ACC-REV-30103"
INCIDENT: Final = "SEC-INC-48301"
CASE: Final = "SEC-ITP-40001"
DATES: Final = ["updatedAt", "closedAt"]
NOW: Final = datetime(2026, 10, 30, 9, tzinfo=UTC)
UPDATED_AT: Final = NOW + timedelta(hours=3)
RESTORED_AT: Final = NOW + timedelta(hours=2)
NEXT_REVIEW: Final = NOW + timedelta(days=180)
REMOVAL_REASON: Final = "Statement run for client 4711 (Example Holding AG) went out wrong"
GRANT_REASON: Final = "Month-end closing for client 4711"
REMOVAL_APPROVER: Final = "skaufmann"
PENDING_APPROVER: Final = "pfrei"
TEAMS: Final = frozenset({"network-security", "soc-l2"})
TICKETS: Final = (REQUEST, PENDING, INCIDENT)


class UsePrincipal(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None: ...


def _stored(user_id: str = USER, request: str = REQUEST) -> StoredMembership:
    return StoredMembership(
        user_id=user_id,
        group_id=GROUP,
        group_name="Finance staff",
        directory=Directory.ACTIVE_DIRECTORY,
        state=MembershipState.ACTIVE,
        request_ticket_id=request,
        pending=Pending(
            operation=Operation.REMOVE,
            ticket_id=PENDING,
            run_ids=["run-30102"],
            requested_by="lhofer",
            approved_by=PENDING_APPROVER,
        ),
        temporary_removal=StoredRemoval(
            incident_ticket_id=INCIDENT,
            requested_by="avogel",
            requested_at=NOW,
            reason=REMOVAL_REASON,
            restored_at=RESTORED_AT,
            approved_by=REMOVAL_APPROVER,
        ),
        review=StoredReview(
            ticket_id=REVIEW,
            decision=ReviewDecision.CONFIRM,
            decided_by="nbaumann",
            decided_at=NOW + timedelta(hours=1),
        ),
        updated_at=UPDATED_AT,
    )


def _ticket(ticket_id: str, kind: TicketType, team: str) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=kind,
        title=f"Ticket {ticket_id}",
        description_md=REMOVAL_REASON if kind is TicketType.INCIDENT else GRANT_REASON,
        state="in_progress" if kind is TicketType.INCIDENT else "implemented",
        priority=Priority.MEDIUM,
        classification=Classification.INTERNAL,
        assignment_group_id=team,
        created_at=NOW - timedelta(days=1),
    )


async def _add_membership(
    session: AsyncSession, user_id: str = USER, request: str = REQUEST
) -> str:
    entity_id = f"group:{GROUP}:member:{user_id}"
    session.add(
        EntityRow(
            id=entity_id,
            kind=EntityKind.GROUP,
            display_name=f"{user_id} in Finance staff",
            attributes=dump(_stored(user_id, request)),
            sources=["active-directory"],
        )
    )
    await session.flush()
    session.add(
        ProvenanceRow(
            object_id=entity_id,
            request_ticket_id=request,
            business_owner_id="rhuber",
            technical_owner_group_id="network-security",
            reason=GRANT_REASON,
            next_review_at=NEXT_REVIEW,
        )
    )
    await session.flush()
    return entity_id


@pytest.fixture
async def membership(session: AsyncSession, demo: None) -> None:
    session.add_all(
        [
            _ticket(REQUEST, TicketType.ACCESS_REQUEST, "network-security"),
            _ticket(PENDING, TicketType.ACCESS_REQUEST, "network-security"),
            _ticket(REVIEW, TicketType.ACCESS_REVIEW, "network-security"),
            _ticket(INCIDENT, TicketType.INCIDENT, "soc-l2"),
        ]
    )
    await session.flush()
    await _add_membership(session)


async def _mask(session: AsyncSession, *ticket_ids: str) -> None:
    """Reclassify ``cid`` with the dates in ``cidFields``: the description and the dates
    are masked for every reader without ``cid.reveal``."""
    for ticket_id in ticket_ids:
        await session.execute(
            text("UPDATE tickets SET classification = 'cid', cid_fields = :f WHERE id = :i"),
            {"f": DATES, "i": ticket_id},
        )


CLEARED: Final = (Classification.CID, frozenset[str](), TEAMS)
UNCLEARED: Final[dict[str, tuple[Classification, frozenset[str], frozenset[str]]]] = {
    "read grant without cid.reveal": (
        Classification.INTERNAL,
        frozenset(f"ticket:{t}" for t in (*TICKETS, REVIEW)),
        frozenset(),
    ),
    "the tickets' teams, cleared below them": (Classification.CONFIDENTIAL, frozenset(), TEAMS),
}


def _use(
    use_principal: UsePrincipal, reader: tuple[Classification, frozenset[str], frozenset[str]]
) -> None:
    clearance, grants, groups = reader
    use_principal(max_classification=clearance, grants=grants, group_ids=groups)


async def _get(
    client: httpx.AsyncClient, route: str, entity_id: str = MEMBERSHIP
) -> httpx.Response:
    path = {
        "getEntity": f"{API_PREFIX}/entities/{entity_id}",
        "getEntityNeighbourhood": f"{API_PREFIX}/entities/{entity_id}/neighbourhood",
        "getEntityProvenance": f"{API_PREFIX}/entities/{entity_id}/provenance",
    }[route]
    response = await client.get(path)
    assert response.status_code == 200, response.text
    return response


def _entity(response: httpx.Response, route: str, entity_id: str = MEMBERSHIP) -> Entity:
    if route == "getEntity":
        return Entity.model_validate(response.json())
    neighbourhood = Neighbourhood.model_validate(response.json())
    [found] = [e for e in neighbourhood.entities if e.id == entity_id]
    return found


def _instants(value: object) -> set[datetime]:
    """Every time in the answer, wherever it is."""
    if isinstance(value, dict):
        return {t for v in value.values() for t in _instants(v)}
    if isinstance(value, list):
        return {t for v in value for t in _instants(v)}
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return set()
        return {parsed} if parsed.tzinfo is not None else set()
    return set()


ENTITY_ROUTES: Final = ["getEntity", "getEntityNeighbourhood"]
EVERY_ROUTE: Final = [*ENTITY_ROUTES, "getEntityProvenance"]
WITHHELD: Final[dict[EntityMaskedField, object]] = {
    EntityMaskedField.ATTRIBUTES_UPDATED_AT: None,
    EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_REASON: CID_MASK,
    EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_RESTORED_AT: None,
    EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_APPROVED_BY: None,
    EntityMaskedField.ATTRIBUTES_PENDING_APPROVED_BY: None,
}
SHOWN: Final[dict[EntityMaskedField, object]] = {
    EntityMaskedField.ATTRIBUTES_UPDATED_AT: "2026-10-30T12:00:00Z",
    EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_REASON: REMOVAL_REASON,
    EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_RESTORED_AT: "2026-10-30T11:00:00Z",
    EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_APPROVED_BY: REMOVAL_APPROVER,
    EntityMaskedField.ATTRIBUTES_PENDING_APPROVED_BY: PENDING_APPROVER,
}


def _attribute(entity: Entity, name: EntityMaskedField) -> object:
    value: object = entity.attributes
    for step in name.removeprefix("attributes.").split("."):
        assert isinstance(value, dict)
        value = value[step]
    return value


@pytest.mark.usefixtures("membership")
@pytest.mark.parametrize("route", EVERY_ROUTE)
async def test_the_cleared_reader_gets_the_same_bytes_after_the_tickets_are_masked(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal, route: str
) -> None:
    _use(use_principal, CLEARED)
    before = await _get(client, route)
    await _mask(session, *TICKETS)
    after = await _get(client, route)

    assert after.content == before.content
    assert '"maskedFields":[]' in after.text
    shown = REMOVAL_REASON if route in ENTITY_ROUTES else GRANT_REASON
    assert shown in after.text


@pytest.mark.usefixtures("membership")
@pytest.mark.parametrize("name", list(WITHHELD), ids=str)
@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
@pytest.mark.parametrize("route", ENTITY_ROUTES)
async def test_an_uncleared_reader_gets_each_attribute_withheld(
    client: httpx.AsyncClient,
    session: AsyncSession,
    use_principal: UsePrincipal,
    route: str,
    reader: str,
    name: EntityMaskedField,
) -> None:
    _use(use_principal, UNCLEARED[reader])
    shown = _entity(await _get(client, route), route)
    assert _attribute(shown, name) == SHOWN[name]
    assert shown.masked_fields == []

    await _mask(session, *TICKETS)
    response = await _get(client, route)
    masked = _entity(response, route)

    assert _attribute(masked, name) == WITHHELD[name]
    assert masked.masked_fields == list(WITHHELD)
    assert REMOVAL_REASON not in response.text
    assert PENDING_APPROVER not in response.text
    assert REMOVAL_APPROVER not in response.text
    assert not _instants(response.json()) & {UPDATED_AT, RESTORED_AT}


@pytest.mark.usefixtures("membership")
@pytest.mark.parametrize("route", ENTITY_ROUTES)
async def test_the_review_and_the_removal_request_stay_as_in_the_identity_answer(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal, route: str
) -> None:
    """AN-112: deciding a review item and asking for a removal never move the ticket, so
    the graph shows them as the identity answer does, and so does every other attribute."""
    _use(use_principal, UNCLEARED["read grant without cid.reveal"])
    before = _entity(await _get(client, route), route)
    await _mask(session, *TICKETS, REVIEW)
    after = _entity(await _get(client, route), route)

    assert after.attributes["review"] == before.attributes["review"]
    for name in WITHHELD:
        assert _attribute(after, name) == WITHHELD[name]
    removal = after.attributes["temporaryRemoval"]
    assert isinstance(removal, dict)
    assert removal["requestedAt"] == "2026-10-30T09:00:00Z"
    untouched = {"updatedAt", "temporaryRemoval", "pending"}
    assert {k: v for k, v in after.attributes.items() if k not in untouched} == {
        k: v for k, v in before.attributes.items() if k not in untouched
    }


@pytest.mark.usefixtures("membership")
@pytest.mark.parametrize("masked", [REQUEST, PENDING, INCIDENT])
async def test_each_attribute_follows_its_own_ticket(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal, masked: str
) -> None:
    """``updatedAt`` follows every ticket the membership names; the removal's fields its
    incident; the pending approver its pending request."""
    expected = {
        REQUEST: [EntityMaskedField.ATTRIBUTES_UPDATED_AT],
        PENDING: [
            EntityMaskedField.ATTRIBUTES_UPDATED_AT,
            EntityMaskedField.ATTRIBUTES_PENDING_APPROVED_BY,
        ],
        INCIDENT: [
            EntityMaskedField.ATTRIBUTES_UPDATED_AT,
            EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_REASON,
            EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_RESTORED_AT,
            EntityMaskedField.ATTRIBUTES_TEMPORARY_REMOVAL_APPROVED_BY,
        ],
    }[masked]
    _use(use_principal, UNCLEARED["read grant without cid.reveal"])
    await _mask(session, masked)
    entity = _entity(await _get(client, "getEntity"), "getEntity")

    assert entity.masked_fields == expected


@pytest.mark.usefixtures("membership")
@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
async def test_the_provenance_withholds_the_next_review_and_the_reason(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal, reader: str
) -> None:
    """The next review is the implementing pass plus the review interval: it follows the
    request's dates, as in the identity answer."""
    _use(use_principal, UNCLEARED[reader])
    await _mask(session, REQUEST)
    response = await _get(client, "getEntityProvenance")
    provenance = Provenance.model_validate(response.json())

    assert provenance.next_review_at is None
    assert provenance.reason == CID_MASK
    assert provenance.approvals == []
    assert [str(n) for n in provenance.masked_fields] == ["reason", "nextReviewAt"]
    assert NEXT_REVIEW not in _instants(response.json())
    assert GRANT_REASON not in response.text


@pytest.mark.usefixtures("membership")
async def test_a_firewall_rule_keeps_its_next_review_behind_a_masked_request(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal
) -> None:
    """Only a membership's next review follows its request: a firewall rule's follows its
    recertification (AN-109), unchanged here."""
    _use(use_principal, UNCLEARED["read grant without cid.reveal"])
    await _mask(session, "FW-REQ-31402")
    provenance = Provenance.model_validate(
        (await _get(client, "getEntityProvenance", "firewall_rule:fw-zh-01-88")).json()
    )

    assert provenance.next_review_at == datetime(2026, 12, 31, tzinfo=UTC)
    assert provenance.masked_fields == ["reason"]


@pytest.mark.usefixtures("membership")
@pytest.mark.parametrize("route", EVERY_ROUTE)
async def test_a_ticket_that_does_not_load_masks_every_copy(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal, route: str
) -> None:
    """Fail closed: the request ticket never loads for anyone (an insider case, which the
    graph never reaches, ADR 0029 IR4), so even the cleared reader gets every copy masked."""
    session.add(_ticket(CASE, TicketType.INSIDER_CASE, "soc-l2"))
    await session.flush()
    entity_id = await _add_membership(session, "pfrei", CASE)
    _use(use_principal, CLEARED)
    response = await _get(client, route, entity_id)

    if route == "getEntityProvenance":
        provenance = Provenance.model_validate(response.json())
        assert provenance.next_review_at is None
        assert [str(n) for n in provenance.masked_fields] == ["reason", "nextReviewAt"]
        return
    entity = _entity(response, route, entity_id)
    assert entity.attributes["updatedAt"] is None
    assert entity.masked_fields == [EntityMaskedField.ATTRIBUTES_UPDATED_AT]


@pytest.mark.parametrize("route", ENTITY_ROUTES)
async def test_a_record_that_does_not_validate_withholds_everything_it_holds(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal, route: str
) -> None:
    attributes = dump(_stored())
    del attributes["userId"]
    session.add(
        EntityRow(
            id=MEMBERSHIP,
            kind=EntityKind.GROUP,
            display_name="jmeier in Finance staff",
            attributes=attributes,
            sources=[],
        )
    )
    await session.flush()
    _use(use_principal, CLEARED)
    response = await _get(client, route)
    entity = _entity(response, route)

    assert entity.masked_fields == list(WITHHELD)
    for name, value in WITHHELD.items():
        assert _attribute(entity, name) == value
    assert REMOVAL_REASON not in response.text


@pytest.mark.usefixtures("membership")
async def test_no_masked_value_reaches_the_logs_or_the_audit_trail(
    client: httpx.AsyncClient,
    session: AsyncSession,
    use_principal: UsePrincipal,
    caplog: pytest.LogCaptureFixture,
) -> None:
    await _mask(session, *TICKETS)
    last = await session.scalar(select(func.coalesce(func.max(AuditRecord.seq), 0)))
    _use(use_principal, UNCLEARED["read grant without cid.reveal"])
    for route in EVERY_ROUTE:
        await _get(client, route)

    assert REMOVAL_REASON not in caplog.text
    assert GRANT_REASON not in caplog.text
    rows = await session.scalars(select(AuditRecord).where(AuditRecord.seq > (last or 0)))
    details = " ".join(str(row.details) for row in rows)
    assert REMOVAL_REASON not in details
    assert GRANT_REASON not in details


@contextmanager
def _statements(session: AsyncSession) -> Iterator[list[str]]:
    """Every SQL statement the session's connection runs inside the block."""
    seen: list[str] = []
    connection = session.bind
    assert connection is not None
    engine = connection.sync_engine

    def record(
        _conn: Connection,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(engine, "before_cursor_execute", record)


ROOT: Final = "user:counting"


async def _members(session: AsyncSession, numbers: range) -> None:
    """Members of the finance group linked from one root, each granted by its own masked
    ``cid`` request, all taken out by the masked incident."""
    for n in numbers:
        request = f"ACC-REQ-{71001 + n}"
        session.add(_ticket(request, TicketType.ACCESS_REQUEST, "network-security"))
        await session.flush()
        await _mask(session, request)
        entity_id = await _add_membership(session, f"member{n}", request)
        session.add(Edge(from_id=ROOT, to_id=entity_id, kind=EdgeKind.MEMBER_OF, sources=[]))
    await session.flush()


async def _count(client: httpx.AsyncClient, session: AsyncSession) -> tuple[int, Neighbourhood]:
    with _statements(session) as seen:
        response = await client.get(f"{API_PREFIX}/entities/{ROOT}/neighbourhood")
    assert response.status_code == 200, response.text
    return len(seen), Neighbourhood.model_validate(response.json())


@pytest.mark.usefixtures("membership")
async def test_one_membership_or_five_run_the_same_statements(
    client: httpx.AsyncClient, session: AsyncSession, use_principal: UsePrincipal
) -> None:
    await _mask(session, *TICKETS)
    session.add(EntityRow(id=ROOT, kind=EntityKind.USER, display_name="Counting", sources=[]))
    await session.flush()
    _use(use_principal, UNCLEARED["read grant without cid.reveal"])
    await _members(session, range(1))
    await _count(client, session)
    one, first = await _count(client, session)
    await _members(session, range(1, 5))
    five, second = await _count(client, session)

    assert len(first.entities) == 2
    assert len(second.entities) == 6
    for entity in second.entities[1:]:
        assert entity.masked_fields == list(WITHHELD)
    assert five == one, f"{one} statements for one membership, {five} for five"


async def test_an_answer_without_a_membership_runs_no_masking_statement(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The demo's zone has neither a firewall record nor a membership: the masking reads
    nothing, not even the row level security."""
    with _statements(session) as seen:
        response = await client.get(f"{API_PREFIX}/entities/zone:office-clients")
    assert response.status_code == 200, response.text

    assert not any("provenance" in s or "set_config" in s for s in seen)
