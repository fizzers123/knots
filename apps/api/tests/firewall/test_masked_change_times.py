"""AN-107: a firewall change's push and verification times follow its ticket's masked dates.

FW-CHG-48231 narrows rule #88: M. Steiner pushes it at ``PUSHED`` (the ticket moves to
``implemented``, its ``updatedAt``) and verifies it at ``VERIFIED`` (the ticket closes, its
``closedAt``). Then the SOC reclassifies the change ``cid`` with both dates in its
``cidFields``. An analyst of another team with ``cid`` clearance reads every firewall change
(``readByTicketType``) but works none of Network Security's, so reads it masked; the
auditor reads every ticket masked. L. Meier works Network Security with ``cid`` clearance:
cleared. The uncleared readers get no time from which a masked date follows to the minute;
the cleared reader's answer is the one of before the reclassification.
"""

from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.firewall import FirewallChange, FirewallChangeMaskedField

from .conftest import PRINCIPALS, Caller, make_principal, outbox_count, outbox_since
from .test_changes import _approve, _propose, _submit

PUSHED: Final = datetime(2026, 10, 30, 10, 47, 13, tzinfo=UTC)
VERIFIED: Final = datetime(2026, 10, 30, 11, 5, 41, tzinfo=UTC)
LATER: Final = datetime(2026, 10, 30, 12, 0, tzinfo=UTC)
SECRETS: Final = tuple(t.strftime("%Y-%m-%dT%H:%M") for t in (PUSHED, VERIFIED))
DATES: Final = ["updatedAt", "closedAt"]

CLEARED: Final = make_principal(
    "lmeier", Role.ANALYST_L1, groups=("network-security",), clearance=Classification.CID
)
OTHER_TEAM: Final = make_principal(
    "jmeier", Role.ANALYST_L2, groups=("soc-l1",), clearance=Classification.CID
)
AUDITOR: Final = PRINCIPALS["aweber"]
UNCLEARED: Final = {"other team": OTHER_TEAM, "auditor": AUDITOR}


async def _set_cid_dates(session: AsyncSession, ticket_id: str) -> None:
    """Reclassify ``cid`` with the dates in ``cidFields``; ``tickets_track_changes`` keeps
    an ``updatedAt`` the writer changes, so it is moved away and back to the verification's."""
    await session.execute(text("RESET ROLE"))
    for updated in (VERIFIED + timedelta(seconds=1), VERIFIED):
        await session.execute(
            text(
                "UPDATE tickets SET classification = 'cid', cid_fields = :f, updated_at = :u "
                "WHERE id = :i"
            ),
            {"f": DATES, "u": updated, "i": ticket_id},
        )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _closed_change(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> str:
    ticket_id = await _propose(client, caller, session)
    await _submit(client, caller, ticket_id)
    await _approve(client, caller, ticket_id)
    caller.use("msteiner")
    caller.now = PUSHED
    pushed = await client.post(f"/firewall/changes/{ticket_id}/push", json={"confirm": True})
    assert pushed.status_code == 200, pushed.text
    caller.now = VERIFIED
    verified = await client.post(f"/firewall/changes/{ticket_id}/verify")
    assert verified.status_code == 200, verified.text
    assert verified.json()["state"] == "closed"
    caller.now = LATER
    return ticket_id


async def _read(
    client: httpx.AsyncClient, caller: Caller, principal: Principal, ticket_id: str
) -> tuple[FirewallChange, str]:
    caller.principal = principal
    response = await client.get(f"/firewall/changes/{ticket_id}")
    assert response.status_code == 200, response.text
    return FirewallChange.model_validate(response.json()), response.text


def _value(change: FirewallChange, field: FirewallChangeMaskedField) -> JsonValue:
    payload: dict[str, JsonValue] = change.model_dump(mode="json", by_alias=True)
    head, _, tail = str(field).partition(".")
    value = payload.get(head)
    if tail and isinstance(value, dict):
        return value.get(tail)
    return value


TIMES: Final = [
    FirewallChangeMaskedField.PUSH_PUSHED_AT,
    FirewallChangeMaskedField.VERIFICATION_VERIFIED_AT,
    FirewallChangeMaskedField.ASSESSMENT,
]


@pytest.mark.parametrize("field", TIMES, ids=str)
@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
async def test_an_uncleared_reader_gets_no_time_of_the_masked_dates(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    field: FirewallChangeMaskedField,
    reader: str,
) -> None:
    ticket_id = await _closed_change(client, caller, session)
    await _set_cid_dates(session, ticket_id)
    before = await outbox_count(session)
    with structlog.testing.capture_logs() as logs:
        change, raw = await _read(client, caller, UNCLEARED[reader], ticket_id)

    assert _value(change, field) is None
    assert field in change.masked_fields
    assert FirewallChangeMaskedField.REASON_MD in change.masked_fields
    assert change.push is not None
    assert change.push.pushed_by == "msteiner"
    assert change.verification is not None
    assert change.verification.checks
    for secret in SECRETS:
        assert secret not in raw
        assert secret not in repr(logs)
        for event in await outbox_since(session, before):
            assert secret not in repr(event.payload)


@pytest.mark.parametrize("field", TIMES, ids=str)
async def test_a_cleared_reader_sees_the_change_as_before(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    field: FirewallChangeMaskedField,
) -> None:
    ticket_id = await _closed_change(client, caller, session)
    _, internal = await _read(client, caller, CLEARED, ticket_id)
    await _set_cid_dates(session, ticket_id)
    change, raw = await _read(client, caller, CLEARED, ticket_id)

    assert raw == internal
    assert change.masked_fields == []
    assert _value(change, field) is not None
    assert change.push is not None
    assert change.push.pushed_at == PUSHED
    assert change.verification is not None
    assert change.verification.verified_at == VERIFIED


async def test_the_pusher_and_verifier_keep_the_times_of_their_own_act(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """M. Steiner works the change, cleared ``confidential``: he reads the ``cid`` change of
    his own team masked (bug 5). His own push and verification keep their times; the
    assessment, the platform's, goes."""
    ticket_id = await _closed_change(client, caller, session)
    await _set_cid_dates(session, ticket_id)
    change, _ = await _read(client, caller, PRINCIPALS["msteiner"], ticket_id)

    assert change.push is not None
    assert change.push.pushed_at == PUSHED
    assert change.verification is not None
    assert change.verification.verified_at == VERIFIED
    assert change.assessment is None
    assert change.masked_fields == [
        FirewallChangeMaskedField.REASON_MD,
        FirewallChangeMaskedField.ASSESSMENT,
    ]
