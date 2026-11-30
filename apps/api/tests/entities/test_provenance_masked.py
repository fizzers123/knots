"""AN-109: a provenance ``reason`` follows its request ticket's description.

The finance staff group exists because of ACC-REQ-30002, a ``cid`` access request whose
justification names a client. A reader for whom the request masks its description (a read
grant without ``cid.reveal``), or who cannot load the request at all, gets the marker and
``["reason"]``; the cleared reader who works the request gets the reason and ``[]``.
"""

from typing import Final, Protocol

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.entities import Provenance, ProvenanceMaskedField
from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK

pytestmark = pytest.mark.usefixtures("demo")

GROUP: Final = "group:finance-staff"
REQUEST: Final = "ACC-REQ-30002"
REASON: Final = "Statement run for client 4711 (Example Holding AG)."


class UsePrincipal(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None: ...


@pytest.fixture
async def cid_request(session: AsyncSession, demo: None) -> None:
    """After the demo: the request's team must exist."""
    session.add(
        Ticket(
            id=REQUEST,
            type=TicketType.ACCESS_REQUEST,
            title="Finance staff for the statement run",
            description_md=REASON,
            state="closed",
            priority=Priority.LOW,
            classification=Classification.CID,
            assignment_group_id="network-security",
        )
    )
    await session.flush()
    session.add(ProvenanceRow(object_id=GROUP, request_ticket_id=REQUEST, reason=REASON))
    await session.flush()


async def _provenance(client: httpx.AsyncClient, entity_id: str = GROUP) -> tuple[Provenance, str]:
    response = await client.get(f"{API_PREFIX}/entities/{entity_id}/provenance")
    assert response.status_code == 200, response.text
    return Provenance.model_validate(response.json()), response.text


READERS: Final[dict[str, tuple[Classification, frozenset[str]]]] = {
    "read grant without cid.reveal": (Classification.INTERNAL, frozenset({f"ticket:{REQUEST}"})),
    "cleared below the request": (Classification.CONFIDENTIAL, frozenset()),
}


@pytest.mark.usefixtures("cid_request")
@pytest.mark.parametrize("reader", list(READERS), ids=str)
async def test_an_uncleared_reader_gets_the_marker_for_the_reason(
    client: httpx.AsyncClient, use_principal: UsePrincipal, reader: str
) -> None:
    clearance, grants = READERS[reader]
    use_principal(max_classification=clearance, grants=grants)
    provenance, raw = await _provenance(client)

    assert provenance.reason == CID_MASK
    assert provenance.masked_fields == [ProvenanceMaskedField.REASON]
    assert provenance.approvals == []
    assert "4711" not in raw
    assert "Example Holding" not in raw


@pytest.mark.usefixtures("cid_request")
async def test_the_cleared_reader_who_works_the_request_reads_the_reason(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    use_principal(max_classification=Classification.CID, group_ids=frozenset({"network-security"}))
    provenance, _ = await _provenance(client)

    assert provenance.reason == REASON
    assert provenance.masked_fields == []


async def test_a_readable_request_keeps_the_reason_and_an_empty_list(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    """Rule #88's FW-REQ-31402 is ``internal``: every reader of the rule reads its reason."""
    use_principal(max_classification=Classification.CONFIDENTIAL)
    provenance, raw = await _provenance(client, "firewall_rule:fw-zh-01-88")

    assert "until FSSO" in provenance.reason
    assert provenance.masked_fields == []
    assert '"maskedFields":[]' in raw


async def test_an_orphan_and_an_empty_reason_name_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    session.add(
        Ticket(
            id=REQUEST,
            type=TicketType.ACCESS_REQUEST,
            title="Hidden",
            state="closed",
            priority=Priority.LOW,
            classification=Classification.CID,
            assignment_group_id="network-security",
        )
    )
    await session.flush()
    session.add(ProvenanceRow(object_id=GROUP, request_ticket_id=None, reason="Imported."))
    session.add(
        ProvenanceRow(object_id="zone:office-clients", request_ticket_id=REQUEST, reason="")
    )
    await session.flush()

    orphan, _ = await _provenance(client)
    empty, _ = await _provenance(client, "zone:office-clients")

    assert (orphan.reason, orphan.masked_fields) == ("Imported.", [])
    assert (empty.reason, empty.masked_fields) == ("", [])
