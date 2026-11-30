"""A masked field that is not text never breaks the ticket's own schema (AN-085, NFR-07).

Every ``TicketMaskedField`` holds a value on the ``cid`` ticket; with that one field in
``cidFields``, the answer is a valid ``Ticket`` for a cleared and an uncleared reader. The
uncleared one gets the marker for free text and a withheld value (``null``, ``[]``) for
every other field, never the value, and the field is named in ``maskedFields``."""

import json

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_contracts.tickets import Ticket, TicketMaskedField
from vibesoar_policy import CID_MASK

from .conftest import CID_INCIDENT, Caller
from .masked_support import LIST_FIELDS, TEAM_TAG, TEXT_FIELDS, fill

CLEARED = "skaufmann"
UNCLEARED = "rkeller"


def withheld(field: TicketMaskedField) -> JsonValue:
    """What the API sends an uncleared reader for ``field`` (the contract's rule)."""
    if field in TEXT_FIELDS:
        return CID_MASK
    if field in LIST_FIELDS:
        return []
    return None


def strings(value: JsonValue) -> list[str]:
    """Every string inside ``value``: what must not reach the uncleared reader."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for item in value for s in strings(item)]
    if isinstance(value, dict):
        return [s for item in value.values() for s in strings(item)]
    return []


def listed(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list), value
    return value


async def _read(client: httpx.AsyncClient, caller: Caller, name: str) -> dict[str, JsonValue]:
    caller.use(name)
    response = await client.get(f"/tickets/{CID_INCIDENT}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert isinstance(body, dict)
    Ticket.model_validate(body)
    return body


@pytest.mark.parametrize("field", list(TicketMaskedField))
async def test_every_masked_field_keeps_the_ticket_valid(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, field: TicketMaskedField
) -> None:
    await fill(session, [field.value], closed=True)

    cleared = await _read(client, caller, CLEARED)
    assert cleared["maskedFields"] == []
    shown = cleared[field.value]
    assert shown not in (None, []), "the fixture gives every field a value"

    masked = await _read(client, caller, UNCLEARED)
    assert field.value in listed(masked["maskedFields"])
    assert masked[field.value] == withheld(field)
    answer = json.dumps(masked)
    for value in strings(shown):
        assert json.dumps(value) not in answer, f"{field}: {value!r} reached the reader"


async def test_a_masked_tags_keeps_only_the_system_tags(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await fill(session, [TicketMaskedField.TAGS.value], closed=False, testing=True)

    cleared = await _read(client, caller, CLEARED)
    assert set(listed(cleared["tags"])) == {TEAM_TAG, TESTING_TAG}

    masked = await _read(client, caller, UNCLEARED)
    assert TicketMaskedField.TAGS in listed(masked["maskedFields"])
    assert masked["tags"] == [TESTING_TAG]
