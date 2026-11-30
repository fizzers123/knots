"""Tags of work items in responses and lists (LV-014, LIVE L12).

- :func:`tags_of` loads the tag IDs of tickets for ``Ticket.tags`` (sorted). It runs in
  the caller's session: ``ticket_tags`` follows its ticket under row level security
  (migration 0014).
- :func:`visible_tags`: the full view shows every tag; the **requester view** (an
  employee on their own portal item, ADR 0012) shows the system tags only. Team tags are
  the SOC's own labels (``insider``, ``regulator-visible``), so they stay internal like
  the team and the priority.
- :func:`tagged_any` and :func:`tagged_none` are the SQL halves of the ``tag`` (any of)
  and ``excludeTag`` (none of) filters, on the index ``(tag_id, ticket_id)``.

Lists decide the tag filter per ticket on the tags the caller sees
(``vibesoar_policy.testing.matches_tag_filter``), so a filter never tells a requester
about a team tag they cannot see. The SQL half is a superset: ``tag`` always, and
``excludeTag`` for the system tags (``testing`` by default), which every view shows.
"""

from collections.abc import Iterable, Sequence

from sqlalchemy import ColumnElement, exists, not_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.tags import SYSTEM_TAGS
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketTag
from vibesoar_policy import TicketView


async def tags_of(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, tuple[str, ...]]:
    """Tag IDs per ticket, sorted. Tickets without tags are missing from the result."""
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(TicketTag.ticket_id, TicketTag.tag_id)
        .where(TicketTag.ticket_id.in_(ticket_ids))
        .order_by(TicketTag.ticket_id, TicketTag.tag_id)
    )
    found: dict[str, list[str]] = {}
    for ticket_id, tag_id in rows:
        found.setdefault(ticket_id, []).append(tag_id)
    return {k: tuple(v) for k, v in found.items()}


def visible_tags(tags: Iterable[str], view: TicketView) -> tuple[str, ...]:
    """The tags the caller sees in ``view``: all of them, or the system tags only in the
    requester view."""
    if view is TicketView.FULL:
        return tuple(tags)
    return system_tags(tags)


def system_tags(tags: Iterable[str]) -> tuple[str, ...]:
    """The system tags of ``tags``: what every reader sees, also where ``tags`` is masked."""
    return tuple(t for t in tags if t in SYSTEM_TAGS)


def _with_tag(tag_ids: Iterable[str]) -> ColumnElement[bool]:
    return exists().where(
        TicketTag.ticket_id == TicketRow.id, TicketTag.tag_id.in_(sorted(tag_ids))
    )


def tagged_any(tag_ids: Iterable[str]) -> ColumnElement[bool]:
    """Tickets carrying at least one of ``tag_ids``."""
    return _with_tag(tag_ids)


def tagged_none(tag_ids: Iterable[str]) -> ColumnElement[bool]:
    """Tickets carrying none of ``tag_ids``."""
    return not_(_with_tag(tag_ids))
