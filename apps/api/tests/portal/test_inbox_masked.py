"""AN-083: an inbox item of a request ticket names what it masks or withholds.

``maskedFields`` comes from the ticketing core's serialization (its ``maskedFields`` and
hidden fields), never from comparing the title with the marker. No shipped role lets an
approver of these portal requests read a ``cid`` item masked, so the test gives the inbox
the serialization a cleared and an uncleared reader get (as ``test_masked_outcome``)."""

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.common import Page
from vibesoar_contracts.inbox import ApprovalInboxItem
from vibesoar_policy import CID_MASK, TicketView

from .conftest import Caller
from .test_routed_approvals import _create

TEXT = frozenset({"title", "descriptionMd"})


def _serve(
    monkeypatch: pytest.MonkeyPatch, masked: list[JsonValue], hidden: frozenset[str]
) -> None:
    def serialized(
        _principal: Principal, _ticket: LoadedTicket, _view: TicketView = TicketView.FULL
    ) -> dict[str, JsonValue]:
        """The real title equals the marker, or the title was masked: the same text."""
        return {"title": CID_MASK, "maskedFields": masked}

    def hidden_fields(
        _principal: Principal, _ticket: LoadedTicket, _view: TicketView
    ) -> frozenset[str]:
        return hidden

    monkeypatch.setattr(tickets_service, "serialize", serialized)
    monkeypatch.setattr(tickets_service, "hidden_fields", hidden_fields)


async def _item(client: httpx.AsyncClient) -> ApprovalInboxItem:
    response = await client.get("/approvals/inbox")
    assert response.status_code == 200, response.text
    [item] = Page[ApprovalInboxItem].model_validate(response.json()).items
    return item


async def test_an_uncleared_approver_gets_the_masked_and_withheld_fields_named(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _create(client, caller, session)
    caller.use("droth")
    _serve(monkeypatch, ["title", "descriptionMd"], TEXT)
    item = await _item(client)
    assert item.title == CID_MASK
    assert [str(f) for f in item.masked_fields] == [
        "title",
        "requestedForId",
        "entitlement",
        "sodConflicts",
    ]
    assert (item.requested_for_id, item.requested_for_name) == (None, None)
    assert (item.entitlement, item.risk_class, item.sod_conflicts) == (None, None, [])


async def test_a_cleared_approver_gets_everything_and_an_empty_list(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real title equals the marker: it is not named, so the web shows it as text."""
    await _create(client, caller, session)
    caller.use("droth")
    _serve(monkeypatch, [], frozenset())
    item = await _item(client)
    assert (item.title, item.masked_fields) == (CID_MASK, [])
    assert (item.requested_for_id, item.requested_for_name) == ("jmeier", "Jana Meier")
    assert item.entitlement is not None
    assert item.sod_conflicts != []
