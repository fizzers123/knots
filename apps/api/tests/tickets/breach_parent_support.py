"""Shared by the ``breach_parent`` tests and the list benchmark (AN-058).

The demo's next ``rbac`` version (``config/rbac/next``: the DPO teams, ``breach_parent``),
the two DPO teams and a fictional DPO of each, and a helper that writes a ``data_breach``
child the way the breaches module stores one (its own ``discovered_at``). Everything is
fictional.
"""

from datetime import UTC, datetime
from functools import cache
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType, Topic
from vibesoar_db.models import AssignmentGroup, GroupMember, Ticket, User
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac

from .conftest import make_principal

ROOT = Path(__file__).resolve().parents[4]
NEXT_RBAC = ROOT / "config" / "rbac" / "next"
DISCOVERED = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)

DPO_CH = make_principal(
    "dpo-ch-1", Role.APPROVER, groups=("dpo-ch",), clearance=Classification.CONFIDENTIAL
)
DPO_EU = make_principal(
    "dpo-eu-1", Role.APPROVER, groups=("dpo-eu",), clearance=Classification.CONFIDENTIAL
)
DPO_CH_CID = make_principal(
    "dpo-ch-2", Role.APPROVER, groups=("dpo-ch",), clearance=Classification.CID
)
"""A dpo-ch DPO whose IdP clearance is ``cid``: their ``cid`` counts on their breaches only."""


@cache
def next_rbac() -> CompiledRbac:
    files = {p.stem: p.read_bytes() for p in sorted(NEXT_RBAC.glob("*.yaml"))}
    return compile_rbac(files)


async def dpo_teams(session: AsyncSession) -> None:
    """The two DPO teams and their people (fixture writes, as the directory would)."""
    await apply_system_scope(session)
    session.add_all(
        [
            AssignmentGroup(
                id="dpo-ch",
                name="DPO Switzerland",
                capability=Capability.TICKETING,
                topic=Topic.DATA_PROTECTION,
            ),
            AssignmentGroup(
                id="dpo-eu",
                name="DPO EU",
                capability=Capability.TICKETING,
                topic=Topic.DATA_PROTECTION,
            ),
        ]
    )
    people: tuple[Principal, ...] = (DPO_CH, DPO_EU, DPO_CH_CID)
    session.add_all(
        User(id=p.user_id, display_name=p.display_name, roles=sorted(r.value for r in p.roles))
        for p in people
    )
    await session.flush()
    session.add_all(
        GroupMember(group_id=group, user_id=p.user_id) for p in people for group in p.group_ids
    )
    await session.flush()


def incident(
    ticket_id: str,
    *,
    classification: Classification = Classification.CONFIDENTIAL,
    group: str = "soc-l2",
    parent: str | None = None,
    created_at: datetime = DISCOVERED,
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=TicketType.INCIDENT,
        title=f"Incident {ticket_id}",
        description_md="Client Example Muster, account 0000-0000."
        if classification is Classification.CID
        else "Malware on a client device.",
        state="in_progress",
        priority=Priority.MEDIUM,
        classification=classification,
        cid_fields=["descriptionMd"] if classification is Classification.CID else [],
        assignment_group_id=group,
        parent_id=parent,
        created_at=created_at,
    )


def breach(
    ticket_id: str,
    parent: str | None,
    *,
    team: str = "dpo-ch",
    assignee: str | None = None,
    created_at: datetime = DISCOVERED,
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=TicketType.DATA_BREACH,
        title=f"Personal-data breach {ticket_id}",
        state="assessing",
        priority=Priority.MEDIUM,
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=team,
        assignee_id=assignee,
        parent_id=parent,
        discovered_at=DISCOVERED,
        created_at=created_at,
    )


async def write(session: AsyncSession, *rows: Ticket) -> None:
    """Fixture writes in system scope, in order (a parent before its child)."""
    await apply_system_scope(session)
    for row in rows:
        session.add(row)
        await session.flush()
