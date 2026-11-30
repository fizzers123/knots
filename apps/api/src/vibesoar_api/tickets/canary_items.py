"""Canary test items (decision G3, GP-006): the database facts behind
``Resource.canary_item``.

A work item is a *canary item* when KNOTS made it for a canary run
(``vibesoar_policy.testing.is_canary_item``): the system tag ``testing``, the system team
``knots-canary``, at least one linked signal, and every linked signal ``testing`` and
registered by a canary run (``canary_runs.registered_signal_ids``). Never a name or an
address: a look-alike alert is a real signal (security review LR-1), so its item is no
canary item and stays readable exactly by those who read real alerts.

- :func:`registered_signals` loads, per candidate item, one flag per linked signal for
  :func:`~vibesoar_api.tickets.service.hydrate`; the policy decides.
- :func:`canary_item_sql` is the same rule in SQL, for the read scope of lists
  (``listing.reader_scope``) and the "Show test items" view of the queues.

Both run in the caller's session. Linked signals follow their ticket under row level
security and never rank above it (``detection/signals.py``: "never upwards"), so a caller
who reads the item sees all of its signals. Only a tampering could link a signal above
the item's classification; the integrity sweep (``vibesoar.canary.integrity``, system
scope) sees every signal and reports such an item as ``unregistered_testing_item``.
"""

from collections.abc import Sequence

from sqlalchemy import ColumnElement, String, and_, any_, cast, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.tickets.tagging import tagged_any
from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db.models import CanaryRun, Signal
from vibesoar_db.models import Ticket as TicketRow


def _registered() -> ColumnElement[bool]:
    """A canary run registered this signal before it injected the event."""
    return exists().where(cast(Signal.id, String) == any_(CanaryRun.registered_signal_ids))


def candidate(assignment_group_id: str | None, tags: Sequence[str]) -> bool:
    """Worth loading the signals for: in ``knots-canary`` and tagged ``testing``."""
    return assignment_group_id == CANARY_TEAM_ID and TESTING_TAG in tags


async def registered_signals(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, tuple[bool, ...]]:
    """Per ticket, one flag per linked signal: ``testing`` and registered by a canary run.
    Tickets without linked signals are missing (no flag, so no canary item)."""
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(Signal.ticket_id, and_(Signal.testing.is_(True), _registered()))
        .where(Signal.ticket_id.in_(sorted(ticket_ids)))
        .order_by(Signal.ticket_id, Signal.id)
    )
    found: dict[str, list[bool]] = {}
    for ticket_id, registered in rows:
        if ticket_id is not None:
            found.setdefault(ticket_id, []).append(bool(registered))
    return {k: tuple(v) for k, v in found.items()}


def canary_item_sql() -> ColumnElement[bool]:
    """``is_canary_item`` in SQL: ``knots-canary``, ``testing``, a linked signal, and no
    linked signal that is not a registered ``testing`` signal."""
    linked = Signal.ticket_id == TicketRow.id
    return and_(
        TicketRow.assignment_group_id == CANARY_TEAM_ID,
        tagged_any((TESTING_TAG,)),
        exists().where(linked),
        ~exists().where(linked, or_(Signal.testing.is_(False), ~_registered())),
    )
