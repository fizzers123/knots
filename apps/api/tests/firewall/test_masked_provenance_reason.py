"""AN-109: a provenance ``reason`` is masked where its request ticket does not load.

This database runs every request as ``app_rw`` under row level security. Rule #90 exists
because of the ``confidential`` FW-REQ-30090. A reader cleared ``internal`` sees the rule
(``internal``) but row level security does not return the request: the reason keeps the
marker (fail closed). A ``confidential`` reader loads the request and reads the reason. The
change record's own provenance repeats the change's reason: it is masked exactly where the
change masks ``reasonMd``.
"""

from typing import Final

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.store import record_id
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.entities import Provenance, ProvenanceMaskedField
from vibesoar_contracts.enums import Classification, EntityKind, Priority, TicketType
from vibesoar_db.models import Entity as EntityRow
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK

from .conftest import PRINCIPALS, RULE_88, Caller, narrow_88
from .test_masked_change_times import CLEARED, UNCLEARED, _closed_change, _set_cid_dates

RULE_90: Final = "firewall_rule:fw-zh-01-90"
REQUEST: Final = "FW-REQ-30090"
REASON: Final = "Payroll export to the bank's payroll provider."
CHANGE_REASON: Final = str(narrow_88()["reasonMd"])


async def _provenance(
    client: httpx.AsyncClient, caller: Caller, principal: Principal, entity_id: str
) -> tuple[Provenance, str]:
    caller.principal = principal
    response = await client.get(f"/entities/{entity_id}/provenance")
    assert response.status_code == 200, response.text
    return Provenance.model_validate(response.json()), response.text


async def test_a_request_the_reader_cannot_load_masks_the_reason(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await session.execute(text("RESET ROLE"))
    session.add(
        Ticket(
            id=REQUEST,
            type=TicketType.FIREWALL_REQUEST,
            title="Payroll export",
            state="closed",
            priority=Priority.LOW,
            classification=Classification.CONFIDENTIAL,
            assignment_group_id="network-security",
        )
    )
    session.add(
        EntityRow(id=RULE_90, kind=EntityKind.FIREWALL_RULE, display_name="Rule #90", sources=[])
    )
    await session.flush()
    session.add(ProvenanceRow(object_id=RULE_90, request_ticket_id=REQUEST, reason=REASON))
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))

    hidden, raw = await _provenance(client, caller, PRINCIPALS["internal-only"], RULE_90)
    loaded, _ = await _provenance(client, caller, PRINCIPALS["msteiner"], RULE_90)

    assert (hidden.reason, hidden.masked_fields) == (CID_MASK, [ProvenanceMaskedField.REASON])
    assert REASON not in raw
    assert (loaded.reason, loaded.masked_fields) == (REASON, [])


async def test_the_change_records_provenance_masks_the_reason_like_the_change(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _closed_change(client, caller, session)
    record = record_id(RULE_88, ticket_id)
    _, before = await _provenance(client, caller, CLEARED, record)
    await _set_cid_dates(session, ticket_id)

    for principal in UNCLEARED.values():
        masked, raw = await _provenance(client, caller, principal, record)
        assert (masked.reason, masked.masked_fields) == (CID_MASK, [ProvenanceMaskedField.REASON])
        assert CHANGE_REASON not in raw
    cleared, after = await _provenance(client, caller, CLEARED, record)
    assert after == before
    assert (cleared.reason, cleared.masked_fields) == (CHANGE_REASON, [])
