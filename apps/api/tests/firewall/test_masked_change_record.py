"""AN-109: a firewall change's record entity follows the change's masking.

FW-CHG-48231 narrows rule #88 and is pushed, verified and closed (AN-107's story). Then the
SOC reclassifies the change ``cid`` with both dates in its ``cidFields``. ``getEntity`` and
``getEntityNeighbourhood`` on its record ``<rule>~fw-chg-48231`` mask exactly what
``getFirewallChange`` masks for the same reader, named in ``maskedFields``: the reason keeps
the marker, the push and verification times and the assessment are ``null``. The cleared
reader gets the stored attributes as they are, with an empty list.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy import event, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.record_masking import CHANGE_FIELDS, entity_field
from vibesoar_api.firewall.store import record_id
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.entities import (
    ATTRIBUTES_PREFIX,
    Entity,
    EntityMaskedField,
    Neighbourhood,
    attribute_at,
)
from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind, Priority, TicketType
from vibesoar_contracts.firewall import FirewallChange, FirewallChangeMaskedField
from vibesoar_db.models import Edge as EdgeRow
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK

from .conftest import (
    PRINCIPALS,
    RULE_88,
    Caller,
    narrow_88,
    outbox_count,
    outbox_since,
)
from .test_masked_change_times import CLEARED, SECRETS, UNCLEARED, _closed_change, _set_cid_dates

REASON: Final = str(narrow_88()["reasonMd"])
CHANGE: Final = "FW-CHG-48231"
RECORD: Final = record_id(RULE_88, CHANGE)
LMEIER_CONFIDENTIAL: Final = PRINCIPALS["lmeier"]
"""Network Security L1, cleared ``confidential``: reads a ``cid`` change of the team masked."""


async def _entity(
    client: httpx.AsyncClient, caller: Caller, principal: Principal, entity_id: str = RECORD
) -> tuple[Entity, str]:
    caller.principal = principal
    response = await client.get(f"/entities/{entity_id}")
    assert response.status_code == 200, response.text
    return Entity.model_validate(response.json()), response.text


async def _change(
    client: httpx.AsyncClient, caller: Caller, principal: Principal
) -> FirewallChange:
    caller.principal = principal
    response = await client.get(f"/firewall/changes/{CHANGE}")
    assert response.status_code == 200, response.text
    return FirewallChange.model_validate(response.json())


async def _stored(session: AsyncSession, entity_id: str = RECORD) -> dict[str, JsonValue]:
    row = await session.scalar(select(EntityRow).where(EntityRow.id == entity_id))
    assert row is not None
    return Entity.model_validate(
        {"id": entity_id, "kind": "firewall_rule", "displayName": "-", "attributes": row.attributes}
    ).attributes


def _attribute(entity: Entity, name: EntityMaskedField) -> JsonValue:
    return attribute_at(entity.attributes, name.removeprefix(ATTRIBUTES_PREFIX))


def test_every_masked_field_of_the_change_has_its_attribute() -> None:
    assert [str(n) for n in CHANGE_FIELDS] == [f"attributes.{n}" for n in FirewallChangeMaskedField]


@pytest.mark.parametrize("field", list(FirewallChangeMaskedField), ids=str)
@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
async def test_an_uncleared_reader_gets_no_masked_value_of_the_record(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    field: FirewallChangeMaskedField,
    reader: str,
) -> None:
    ticket_id = await _closed_change(client, caller, session)
    assert ticket_id == CHANGE
    await _set_cid_dates(session, ticket_id)
    before = await outbox_count(session)
    with structlog.testing.capture_logs() as logs:
        entity, raw = await _entity(client, caller, UNCLEARED[reader])
    change = await _change(client, caller, UNCLEARED[reader])

    name = entity_field(field)
    assert name in entity.masked_fields
    expected: JsonValue = CID_MASK if field is FirewallChangeMaskedField.REASON_MD else None
    assert _attribute(entity, name) == expected
    assert [str(n) for n in entity.masked_fields] == [
        f"attributes.{n}" for n in change.masked_fields
    ]
    for secret in (*SECRETS, REASON):
        assert secret not in raw
        assert secret not in repr(logs)
        for written in await outbox_since(session, before):
            assert secret not in repr(written.payload)


@pytest.mark.parametrize("field", list(FirewallChangeMaskedField), ids=str)
async def test_a_cleared_reader_gets_the_stored_record_unchanged(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    field: FirewallChangeMaskedField,
) -> None:
    ticket_id = await _closed_change(client, caller, session)
    before_reclassification, internal = await _entity(client, caller, CLEARED)
    await _set_cid_dates(session, ticket_id)
    entity, raw = await _entity(client, caller, CLEARED)

    assert raw == internal
    assert entity == before_reclassification
    assert entity.masked_fields == []
    assert entity.attributes == await _stored(session)
    assert _attribute(entity, entity_field(field)) is not None


async def test_the_neighbourhood_masks_the_record_like_get_entity(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _closed_change(client, caller, session)
    await _set_cid_dates(session, CHANGE)
    alone, _ = await _entity(client, caller, UNCLEARED["auditor"])
    response = await client.get(f"/entities/{RECORD}/neighbourhood")
    assert response.status_code == 200, response.text
    neighbourhood = Neighbourhood.model_validate(response.json())

    assert neighbourhood.entities[0] == alone
    for secret in (*SECRETS, REASON):
        assert secret not in response.text


async def test_the_pusher_keeps_the_times_of_his_own_act_on_the_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """As on the change (AN-107): M. Steiner's own push and verification keep their times;
    the reason and the assessment go."""
    await _closed_change(client, caller, session)
    await _set_cid_dates(session, CHANGE)
    entity, raw = await _entity(client, caller, PRINCIPALS["msteiner"])

    assert entity.masked_fields == [
        EntityMaskedField.ATTRIBUTES_REASON_MD,
        EntityMaskedField.ATTRIBUTES_ASSESSMENT,
    ]
    for secret in SECRETS:
        assert secret in raw
    assert REASON not in raw


async def test_a_ticket_reclassified_after_the_record_masks_by_what_it_is_now(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The record keeps the classification of its proposal (``confidential``); the ticket is
    raised to ``cid`` later. A ``confidential`` reader of the team still sees the record,
    and its reason is masked, decided on the ticket as it is now."""
    await _closed_change(client, caller, session)
    shown, _ = await _entity(client, caller, LMEIER_CONFIDENTIAL)
    assert shown.attributes["reasonMd"] == REASON
    await session.execute(text("RESET ROLE"))
    await session.execute(
        text("UPDATE tickets SET classification = 'cid' WHERE id = :i"), {"i": CHANGE}
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))
    assert (await _stored(session))["classification"] == "confidential"

    entity, raw = await _entity(client, caller, LMEIER_CONFIDENTIAL)

    assert entity.masked_fields == [EntityMaskedField.ATTRIBUTES_REASON_MD]
    assert entity.attributes["reasonMd"] == CID_MASK
    assert REASON not in raw


async def test_a_record_whose_ticket_does_not_load_masks_everything(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Fail closed: a record whose ticket the caller's scope does not return (here one that
    does not exist) masks every attribute it holds."""
    await _closed_change(client, caller, session)
    orphan = record_id(RULE_88, "FW-CHG-99999")
    attributes = {**(await _stored(session)), "ticketId": "FW-CHG-99999"}
    session.add(
        EntityRow(
            id=orphan,
            kind=EntityKind.FIREWALL_RULE,
            display_name="Rule #88 change FW-CHG-99999",
            attributes=attributes,
            sources=[],
        )
    )
    await session.flush()

    entity, raw = await _entity(client, caller, CLEARED, orphan)

    assert entity.masked_fields == list(CHANGE_FIELDS)
    for secret in (*SECRETS, REASON):
        assert secret not in raw


async def test_a_cleared_cid_reader_of_the_record_leaves_one_read_audit(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _closed_change(client, caller, session)
    await _set_cid_dates(session, CHANGE)
    before = await outbox_count(session)
    await _entity(client, caller, CLEARED)
    reads = [e for e in await outbox_since(session, before) if e.event_type == "ticket.read"]
    assert [r.aggregate_id for r in reads] == [CHANGE]

    before = await outbox_count(session)
    await _entity(client, caller, UNCLEARED["auditor"])
    assert [e.event_type for e in await outbox_since(session, before)] == []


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


async def _more_change_records(session: AsyncSession, count: int) -> None:
    """``count`` more change records of rule #88, each of its own ``cid`` change ticket,
    linked to the rule, so the rule's neighbourhood holds ``count + 1`` records."""
    attributes = await _stored(session)
    await session.execute(text("RESET ROLE"))
    for n in range(count):
        ticket_id = f"FW-CHG-{70001 + n}"
        session.add(
            Ticket(
                id=ticket_id,
                type=TicketType.FIREWALL_CHANGE,
                title=f"Change {n}",
                state="open",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                assignment_group_id="network-security",
            )
        )
        await session.flush()
        entity_id = record_id(RULE_88, ticket_id)
        session.add(
            EntityRow(
                id=entity_id,
                kind=EntityKind.FIREWALL_RULE,
                display_name=f"Rule #88 change {ticket_id}",
                attributes={**attributes, "ticketId": ticket_id},
                sources=[],
            )
        )
        await session.flush()
        session.add(EdgeRow(from_id=RULE_88, to_id=entity_id, kind=EdgeKind.OWNS, sources=[]))
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _neighbourhood_statements(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> tuple[int, Neighbourhood]:
    caller.principal = UNCLEARED["auditor"]
    with _statements(session) as seen:
        response = await client.get(f"/entities/{RULE_88}/neighbourhood")
    assert response.status_code == 200, response.text
    return len(seen), Neighbourhood.model_validate(response.json())


async def test_the_neighbourhood_loads_the_tickets_of_its_records_in_one_batch(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """No N+1: one record or five, the answer runs the same statements."""
    await _closed_change(client, caller, session)
    await _set_cid_dates(session, CHANGE)
    session.add(EdgeRow(from_id=RULE_88, to_id=RECORD, kind=EdgeKind.OWNS, sources=[]))
    await session.flush()
    await _neighbourhood_statements(client, caller, session)
    one, first = await _neighbourhood_statements(client, caller, session)
    await _more_change_records(session, 4)
    five, second = await _neighbourhood_statements(client, caller, session)

    records = [e for e in second.entities if "~fw-chg-" in e.id]
    assert len([e for e in first.entities if "~fw-chg-" in e.id]) == 1
    assert len(records) == 5
    assert all(EntityMaskedField.ATTRIBUTES_REASON_MD in e.masked_fields for e in records)
    assert five == one, f"{one} statements for one record, {five} for five"


async def test_the_auditor_and_another_team_read_the_change_and_record_alike(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The record names exactly the change's ``maskedFields`` for every reader."""
    await _closed_change(client, caller, session)
    await _set_cid_dates(session, CHANGE)
    readers = [*UNCLEARED.values(), CLEARED, PRINCIPALS["msteiner"], LMEIER_CONFIDENTIAL]
    for principal in readers:
        entity, _ = await _entity(client, caller, principal)
        change = await _change(client, caller, principal)
        assert [str(n) for n in entity.masked_fields] == [
            f"attributes.{n}" for n in change.masked_fields
        ], principal.user_id
