"""What a hold holds (ADR 0029 IR7): the tickets with their children and links, and their
attachments, linked signals and action-run results. Bronze rows and enrichment snapshots
are taken by the database (``legal_hold_take``, migration 0053).

Everything here runs **in system scope** (``vibesoar_db.rls.system_writes``), after the
policy allowed the order: a ``legal_counsel`` holds tickets they never read (IR3), and a
hold that missed a row the counsel cannot see would not hold it. Nothing read here leaves
the server: the answer carries the ordered ticket ids and counts only.

- **Children:** every descendant through ``parent_id`` (breaches and tasks under an
  incident), to any depth.
- **Links:** the parent of an ordered ticket, and the work items a held security
  exception covers (``exception_details.covered_ticket_ids``); each link brings its own
  descendants. :data:`LINK_SOURCES` is the seam for later links (the insider case's
  trigger, AN-022): a link source is a query from held ids to linked ids.
- At most :data:`MAX_HELD` tickets in one hold (409 ``hold_too_large``): a hold names what
  Legal asked for, never a search.
"""

from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.insider_cases.links import trigger_of_cases
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.legal_holds import MAX_HELD_TICKETS, LegalHoldObjectKind
from vibesoar_db.models import ActionRun, CommentAttachment, ExceptionDetailsRow, Signal, Ticket

MAX_HELD: Final = MAX_HELD_TICKETS
"""Held tickets per hold, children and links included (the contract's ``ticketIds``)."""

type LinkSource = Callable[[AsyncSession, Sequence[str]], Awaitable[set[str]]]


async def _parents(session: AsyncSession, ids: Sequence[str]) -> set[str]:
    rows = await session.scalars(
        select(Ticket.parent_id).where(Ticket.id.in_(ids), Ticket.parent_id.is_not(None))
    )
    return {p for p in rows if p is not None}


async def _covered(session: AsyncSession, ids: Sequence[str]) -> set[str]:
    rows = await session.scalars(
        select(ExceptionDetailsRow.covered_ticket_ids).where(ExceptionDetailsRow.ticket_id.in_(ids))
    )
    return {t for covered in rows for t in covered}


LINK_SOURCES: tuple[LinkSource, ...] = (_parents, _covered, trigger_of_cases)
"""The links of a held ticket (module doc): the parent, the work items a held security
exception covers, and the trigger incident of a held insider case (AN-022: one way only,
from the case to its trigger, never from an incident to a case about a person, IR4)."""


@dataclass(frozen=True)
class Scope:
    """The tickets a hold holds: ``ordered`` (Legal named them) and all of ``held``."""

    ordered: tuple[str, ...]
    held: tuple[str, ...]


def _too_large() -> ApiError:
    return ApiError(
        409,
        ErrorCode.CONFLICT,
        "The hold would hold too many work items; name fewer",
        {"reason": "hold_too_large", "max": MAX_HELD},
    )


async def known(session: AsyncSession, ticket_ids: Sequence[str]) -> None:
    """422 for the first ticket id that does not exist (system scope: existence only)."""
    found = set(await session.scalars(select(Ticket.id).where(Ticket.id.in_(ticket_ids))))
    for index, ticket_id in enumerate(ticket_ids):
        if ticket_id not in found:
            raise ApiError(
                422,
                ErrorCode.VALIDATION_FAILED,
                "Unknown work item",
                {"field": "ticketIds", "index": index},
            )


async def _descendants(session: AsyncSession, roots: Iterable[str]) -> set[str]:
    found = set(roots)
    frontier = sorted(found)
    while frontier:
        children = set(
            await session.scalars(select(Ticket.id).where(Ticket.parent_id.in_(frontier)))
        )
        frontier = sorted(children - found)
        found |= children
        if len(found) > MAX_HELD:
            raise _too_large()
    return found


async def scope(
    session: AsyncSession,
    ticket_ids: Sequence[str],
    *,
    include_children: bool,
    include_links: bool,
) -> Scope:
    held = set(ticket_ids)
    if include_links:
        for source in LINK_SOURCES:
            held |= await source(session, sorted(held & set(ticket_ids)))
        held = set(await session.scalars(select(Ticket.id).where(Ticket.id.in_(sorted(held)))))
    if include_children:
        held = await _descendants(session, held)
    if len(held) > MAX_HELD:
        raise _too_large()
    return Scope(ordered=tuple(ticket_ids), held=tuple(sorted(held)))


async def objects(
    session: AsyncSession, held: Sequence[str]
) -> list[tuple[LegalHoldObjectKind, str, str]]:
    """``(kind, object id, ticket id)`` of the tickets, attachments, signals and action-run
    results of ``held``."""
    found: list[tuple[LegalHoldObjectKind, str, str]] = [
        (LegalHoldObjectKind.TICKET, t, t) for t in held
    ]
    attachments = await session.execute(
        select(CommentAttachment.id, CommentAttachment.ticket_id).where(
            CommentAttachment.ticket_id.in_(held)
        )
    )
    found.extend((LegalHoldObjectKind.ATTACHMENT, str(i), t) for i, t in attachments)
    signals = await session.execute(
        select(Signal.id, Signal.ticket_id).where(Signal.ticket_id.in_(held))
    )
    found.extend((LegalHoldObjectKind.SIGNAL, str(i), t) for i, t in signals if t)
    runs = await session.execute(
        select(ActionRun.id, ActionRun.ticket_id).where(ActionRun.ticket_id.in_(held))
    )
    found.extend((LegalHoldObjectKind.ACTION_RUN_RESULT, str(i), t) for i, t in runs)
    return found


TAKE: Final = text("SELECT object_kind, held FROM legal_hold_take(:hold_id)")


async def take(session: AsyncSession, hold_id: str) -> dict[LegalHoldObjectKind, int]:
    """The database's part (migration 0053): Bronze rows, evidence copies, snapshots; the
    hold's object counts per kind."""
    counts: dict[LegalHoldObjectKind, int] = {}
    for kind, held in await session.execute(TAKE, {"hold_id": hold_id}):
        counts[LegalHoldObjectKind(str(kind))] = int(held)
    return counts
