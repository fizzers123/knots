"""The portal masks a ``cid`` item's outcome where the ticketing core masked its title, from
the serialization's ``maskedFields`` (AN-079), never by comparing the title with the
marker: a real title that equals the marker leaves a cleared reader's outcome in full.

No shipped role lets an employee read a ``cid`` item in the portal (deny by default), so the
test builds the item from a real portal report and gives ``portal.service._view`` the
serialization a cleared and an uncleared reader get."""

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.portal import service as portal_service
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.enums import Classification
from vibesoar_policy import CID_MASK, TicketView

from .conftest import NOW, Caller
from .test_security_reports import REPORT

OUTCOME = "A legitimate invoice. Thank you for reporting."


@pytest.mark.parametrize(
    ("masked", "outcome", "named"),
    [([], OUTCOME, []), (["title"], CID_MASK, ["title", "outcome"])],
)
async def test_the_outcome_follows_the_masked_title_not_its_text(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    masked: list[JsonValue],
    outcome: str,
    named: list[str],
) -> None:
    """AN-083: the item names what it masked, so the web shows the placeholder there and a
    real title that equals the marker as text."""
    created = await client.post("/portal/security-reports", json=REPORT)
    assert created.status_code == 201, created.text
    ticket, view = await tickets_service.require_view(
        session, caller.principal, str(created.json()["ticketId"]), NOW, requester_view=True
    )
    ticket.row.classification = Classification.CID
    ticket.row.outcome_text = OUTCOME

    def serialized(
        principal: Principal, loaded: LoadedTicket, shown_as: TicketView = TicketView.FULL
    ) -> dict[str, JsonValue]:
        """The real title equals the marker, or the title was masked: the same text."""
        return real(principal, loaded, shown_as) | {"title": CID_MASK, "maskedFields": masked}

    real = tickets_service.serialize
    monkeypatch.setattr(tickets_service, "serialize", serialized)
    item = portal_service._view(caller.principal, ticket, view, None)
    assert item.title == CID_MASK
    assert item.outcome == outcome
    assert [str(f) for f in item.masked_fields] == named


async def test_a_masked_title_without_an_outcome_names_the_title_only(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = await client.post("/portal/security-reports", json=REPORT)
    assert created.status_code == 201, created.text
    ticket, view = await tickets_service.require_view(
        session, caller.principal, str(created.json()["ticketId"]), NOW, requester_view=True
    )
    ticket.row.classification = Classification.CID
    ticket.row.outcome_text = None

    def serialized(
        principal: Principal, loaded: LoadedTicket, shown_as: TicketView = TicketView.FULL
    ) -> dict[str, JsonValue]:
        return real(principal, loaded, shown_as) | {"title": CID_MASK, "maskedFields": ["title"]}

    real = tickets_service.serialize
    monkeypatch.setattr(tickets_service, "serialize", serialized)
    item = portal_service._view(caller.principal, ticket, view, None)
    assert (item.outcome, [str(f) for f in item.masked_fields]) == (None, ["title"])
