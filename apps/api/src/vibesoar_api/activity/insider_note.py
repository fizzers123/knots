"""The trigger's note "Linked to an insider risk case" (ADR 0029 IR10, IR4; AN-023).

"Activity on the trigger shows only 'linked to an insider risk case', and only to the case's
readers." The note is **not stored** on the trigger: it is derived on each read of the
trigger's feed (``listActivity``), from ``insider_cases.trigger_ticket_id``, and shown only to
a reader whose level on that case is ``case`` or ``identity``
(``vibesoar_policy.insider.read_level``) and who reads the trigger in the full view. So:

- every other reader of the incident (the SOC analyst who triaged it, a stub reader,
  ``platform_admin``, the requester view) sees no entry, no count and no gap in the feed;
- nothing about the case is written on the trigger, so no export, audit record or later
  change of the policy can expose a stored link; the case's own ``insider.case_opened``
  stays its one audit record and one activity entry;
- the note holds the fixed sentence only: no case id, no subject, no pseudonym, no actor
  and no link (the stricter reading of "only"; the case's readers reach it through
  ``listTicketStubs`` and the case routes).

The entry id is a UUIDv5 of the case id, its time the case's creation, so the feed's
cursor and order hold. A case whose subject link the retention sweep deleted shows no note.

``vibesoar_api.insider_cases`` is imported where it is used, never at module level: its
package loads its routes, which reach ``config``, ``activity``, ``portal`` and back into
``identity`` and ``tickets``. A module-level import here closed that cycle and crashed
the identity reconciler at start (``tests/tickets/test_import_order.py``).
"""

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.activity import ActivityEntry
from vibesoar_contracts.enums import ActivityKind, ActivityVisibility, Classification
from vibesoar_db.models import InsiderCaseRecord
from vibesoar_db.rls import system_writes
from vibesoar_markdown import render
from vibesoar_policy.insider import read_level

TEXT: Final = "Linked to an insider risk case."
NAMESPACE: Final = uuid.UUID("3b0f4c6e-8d21-5a7f-9c3e-1e6a2d4b7f90")
"""Of the derived note's id (UUIDv5 of the case id)."""


async def notes(
    session: AsyncSession, principal: Principal, trigger_id: str, now: datetime
) -> list[ActivityEntry]:
    """The derived notes of ``trigger_id`` that ``principal`` reads, oldest first."""
    from vibesoar_api.insider_cases import records
    from vibesoar_api.insider_cases.service import CASE_LEVELS

    async with system_writes(session):
        case_ids: Sequence[str] = list(
            await session.scalars(
                select(InsiderCaseRecord.ticket_id)
                .where(
                    InsiderCaseRecord.trigger_ticket_id == trigger_id,
                    InsiderCaseRecord.deleted_at.is_(None),
                )
                .order_by(InsiderCaseRecord.ticket_id)
            )
        )
    found: list[tuple[datetime, ActivityEntry]] = []
    for case_id in case_ids:
        case = await records.load(session, case_id, now)
        if case is None or case.record.deleted_at is not None:
            continue
        if read_level(principal, case.resource(now)) not in CASE_LEVELS:
            continue
        found.append(
            (
                case.ticket.created_at,
                ActivityEntry(
                    id=str(uuid.uuid5(NAMESPACE, case_id)),
                    ticket_id=trigger_id,
                    kind=ActivityKind.SYSTEM,
                    actor_id=None,
                    text_md=TEXT,
                    classification=Classification.INTERNAL,
                    visibility=ActivityVisibility.INTERNAL,
                    html=render(TEXT),
                    created_at=case.ticket.created_at,
                ),
            )
        )
    return [entry for _, entry in sorted(found, key=lambda pair: (pair[0], pair[1].id))]
