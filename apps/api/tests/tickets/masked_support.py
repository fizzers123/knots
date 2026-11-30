"""The ``cid`` ticket with a value in every maskable field (AN-085), for the masked-field
tests: each value occurs once in the answer, so a test can tell it is never shown."""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.tags import TESTING_TAG, TagKind
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import (
    LegalHold,
    LegalHoldObject,
    Service,
    Tag,
    TicketService,
    TicketSlaClock,
    TicketTag,
)
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import SYSTEM_SCOPE_SQL

from .conftest import CID_INCIDENT, INCIDENT

DUE = datetime(2026, 11, 30, 17, tzinfo=UTC)
CLOCK_DUE = datetime(2026, 12, 4, 9, tzinfo=UTC)
UPDATED = datetime(2026, 10, 21, 8, 15, tzinfo=UTC)
CLOSED = datetime(2026, 10, 22, 16, 40, tzinfo=UTC)
TEAM_TAG = "client-data"
SERVICE = "AA-0042"
HOLD = "LH-7"
DROP_SYSTEM_SCOPE = text("SELECT set_config('vibesoar.system_scope', '', true)")

TEXT_FIELDS = frozenset({TicketMaskedField.TITLE, TicketMaskedField.DESCRIPTION_MD})
"""The free text: masked with the marker. Every other field is withheld."""
LIST_FIELDS = frozenset(
    {
        TicketMaskedField.SERVICE_IDS,
        TicketMaskedField.SLA,
        TicketMaskedField.TAGS,
        TicketMaskedField.LEGAL_HOLDS,
    }
)
"""The list fields: withheld as ``[]``; the others as ``null``."""


@dataclass(frozen=True)
class People:
    """Who the filled ticket names. Each is a different person."""

    assignee: str = "skaufmann"
    requester: str = "rhuber"
    creator: str = "aweber"


DEFAULT_PEOPLE = People()


async def _tag_as_knots(session: AsyncSession, tag_id: str) -> None:
    """A system tag: only KNOTS sets one (system scope)."""
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        session.add(TicketTag(ticket_id=CID_INCIDENT, tag_id=tag_id))
        await session.flush()
    finally:
        await session.execute(DROP_SYSTEM_SCOPE)


async def fill(
    session: AsyncSession,
    cid_fields: list[str],
    *,
    closed: bool,
    people: People = DEFAULT_PEOPLE,
    testing: bool = False,
) -> None:
    """Give every maskable field of the ``cid`` ticket a value and name ``cidFields``.

    ``closed``: ``resolved`` with ``closedAt``, else ``in_progress`` (in the default lists).
    ``testing``: also tagged with the system tag ``testing``."""
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    session.add_all(
        [
            Tag(id=TEAM_TAG, label="Client data", kind=TagKind.TEAM),
            Service(
                id=SERVICE,
                name="E-banking",
                criticality=ServiceCriticality.TIER0,
                data_classification=Classification.CID,
                owner_id="rhuber",
                business_unit="Retail",
            ),
            LegalHold(
                id=HOLD,
                legal_reference="LR-1",
                reason="Litigation hold on the statement records.",
                ordered_by="aweber",
            ),
        ]
    )
    await session.flush()
    if testing:
        await _tag_as_knots(session, TESTING_TAG)
    session.add_all(
        [
            TicketTag(ticket_id=CID_INCIDENT, tag_id=TEAM_TAG),
            TicketService(ticket_id=CID_INCIDENT, service_id=SERVICE),
            LegalHoldObject(
                hold_id=HOLD, object_kind="ticket", object_id=CID_INCIDENT, ticket_id=CID_INCIDENT
            ),
            TicketSlaClock(ticket_id=CID_INCIDENT, name="resolution", due_at=CLOCK_DUE),
        ]
    )
    await session.execute(
        update(TicketRow)
        .where(TicketRow.id == CID_INCIDENT)
        .values(
            state="resolved" if closed else "in_progress",
            assignee_id=people.assignee,
            requester_id=people.requester,
            created_by=people.creator,
            parent_id=INCIDENT,
            updated_at=UPDATED,
            closed_at=CLOSED if closed else None,
            due_at=DUE,
            source="mail-gateway",
            sla_policy_id="incident-high",
            cid_fields=cid_fields,
        )
    )
    await session.flush()
