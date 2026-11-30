"""AN-109: a recertification's ``appliedAt`` and the rule's ``nextReviewAt`` follow the
recertification's masked dates.

Rule #88's owner confirms its recertification, and L. Meier applies it at ``APPLIED``: the
ticket moves to ``implemented`` (its ``updatedAt``), the record keeps ``appliedAt`` and the
rule's provenance gets ``nextReviewAt = APPLIED + 365 days``. Then the ticket is
reclassified ``cid`` with its dates in ``cidFields``. A reader for whom those dates are
masked gets neither time; the cleared reader's answers are those of before.
"""

from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.store import record_id
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.entities import Entity, EntityMaskedField, Provenance, ProvenanceMaskedField

from .conftest import RULE_88, Caller, imported
from .test_masked_change_times import CLEARED, UNCLEARED

APPLIED: Final = datetime(2026, 10, 30, 14, 23, 37, tzinfo=UTC)
NEXT_REVIEW: Final = APPLIED + timedelta(days=365)
SECRETS: Final = tuple(t.strftime("%Y-%m-%dT%H:%M") for t in (APPLIED, NEXT_REVIEW))


async def _applied(client: httpx.AsyncClient, caller: Caller) -> str:
    await imported(client, caller)
    caller.use("lmeier")
    campaign = await client.post(
        "/firewall/recertification-campaigns", json={"dueBefore": caller.now.isoformat()}
    )
    assert campaign.status_code == 201, campaign.text
    [ticket] = campaign.json()["tickets"]
    ticket_id = str(ticket["ticketId"])
    moved = await client.post(
        f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
    )
    assert moved.status_code == 200, moved.text
    caller.use("rhuber")
    approved = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert approved.status_code == 200, approved.text
    caller.use("lmeier")
    caller.now = APPLIED
    applied = await client.post(f"/firewall/recertifications/{ticket_id}/apply")
    assert applied.status_code == 200, applied.text
    caller.now = APPLIED + timedelta(hours=2)
    return ticket_id


async def _reclassify(session: AsyncSession, ticket_id: str, cid_fields: list[str]) -> None:
    """``cid`` with ``cid_fields``; the ``updatedAt`` stays the applying's (moved away and
    back, as ``tickets_track_changes`` keeps an ``updatedAt`` the writer changes)."""
    await session.execute(text("RESET ROLE"))
    for updated in (APPLIED + timedelta(seconds=1), APPLIED):
        await session.execute(
            text(
                "UPDATE tickets SET classification = 'cid', cid_fields = :f, updated_at = :u "
                "WHERE id = :i"
            ),
            {"f": cid_fields, "u": updated, "i": ticket_id},
        )
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _record(
    client: httpx.AsyncClient, caller: Caller, principal: Principal, ticket_id: str
) -> tuple[Entity, str]:
    caller.principal = principal
    response = await client.get(f"/entities/{record_id(RULE_88, ticket_id)}")
    assert response.status_code == 200, response.text
    return Entity.model_validate(response.json()), response.text


async def _provenance(
    client: httpx.AsyncClient, caller: Caller, principal: Principal
) -> tuple[Provenance, str]:
    caller.principal = principal
    response = await client.get(f"/entities/{RULE_88}/provenance")
    assert response.status_code == 200, response.text
    return Provenance.model_validate(response.json()), response.text


@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
async def test_an_uncleared_reader_gets_neither_the_applying_nor_the_next_review(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, reader: str
) -> None:
    ticket_id = await _applied(client, caller)
    await _reclassify(session, ticket_id, ["updatedAt", "closedAt"])

    record, raw_record = await _record(client, caller, UNCLEARED[reader], ticket_id)
    provenance, raw_provenance = await _provenance(client, caller, UNCLEARED[reader])

    assert record.attributes["appliedAt"] is None
    assert record.masked_fields == [EntityMaskedField.ATTRIBUTES_APPLIED_AT]
    assert provenance.next_review_at is None
    assert provenance.masked_fields == [ProvenanceMaskedField.NEXT_REVIEW_AT]
    assert provenance.request_ticket_id == "FW-REQ-31402"
    for secret in SECRETS:
        assert secret not in raw_record
        assert secret not in raw_provenance


async def test_a_cleared_reader_sees_both_times_as_before(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _applied(client, caller)
    _, record_before = await _record(client, caller, CLEARED, ticket_id)
    _, provenance_before = await _provenance(client, caller, CLEARED)
    await _reclassify(session, ticket_id, ["updatedAt", "closedAt"])

    record, raw_record = await _record(client, caller, CLEARED, ticket_id)
    provenance, raw_provenance = await _provenance(client, caller, CLEARED)

    assert raw_record == record_before
    assert raw_provenance == provenance_before
    assert record.masked_fields == []
    assert provenance.masked_fields == []
    assert record.attributes["appliedAt"] == "2026-10-30T14:23:37Z"
    assert provenance.next_review_at == NEXT_REVIEW


@pytest.mark.parametrize("reader", list(UNCLEARED), ids=str)
async def test_a_cid_recertification_without_masked_dates_keeps_both_times(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, reader: str
) -> None:
    """Only masked dates take their times with them (AN-105): a ``cid`` recertification
    whose ``cidFields`` name no date shows both."""
    ticket_id = await _applied(client, caller)
    await _reclassify(session, ticket_id, [])

    record, _ = await _record(client, caller, UNCLEARED[reader], ticket_id)
    provenance, _ = await _provenance(client, caller, UNCLEARED[reader])

    assert record.masked_fields == []
    assert record.attributes["appliedAt"] == "2026-10-30T14:23:37Z"
    assert provenance.masked_fields == []
    assert provenance.next_review_at == NEXT_REVIEW
