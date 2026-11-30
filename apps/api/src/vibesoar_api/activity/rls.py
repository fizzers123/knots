"""Row level security scope for a transaction (migrations 0004 and 0010, NFR-07).

``tickets`` and ``activity_entries`` filter rows by ``vibesoar.max_classification`` and
``vibesoar.ticket_grants``; the outbox also by ``vibesoar.system_scope``. The settings
are transaction-local (``SET LOCAL``), so they end with the transaction and never leak to
the next user of a pooled connection.
"""

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import apply_row_security
from vibesoar_api.kernel.principal import Principal
from vibesoar_db.rls import MAX_CLASSIFICATION, TICKET_GRANTS, apply_system_scope

__all__ = ["MAX_CLASSIFICATION", "TICKET_GRANTS", "scope_to_reader", "scope_to_system_writer"]
GRANT_PREFIX = "ticket:"


async def _set_local(session: AsyncSession, name: str, value: str) -> None:
    """``set_config(..., true)`` is ``SET LOCAL`` with a bound parameter instead of string
    building."""
    await session.execute(select(func.set_config(name, value, True)))


async def scope_to_reader(session: AsyncSession, principal: Principal) -> None:
    """The database sees what the caller may see: the same scope as every other module
    (``vibesoar_api.authz.apply_row_security``: clearance, explicit grants and masked
    ``cid`` reads). It used to set the raw ``max_classification`` and ``ticket:`` grants
    only, so a ``platform_admin`` with a ``cid`` claim was not held at ``internal``."""
    await apply_row_security(session, principal)


async def scope_to_system_writer(session: AsyncSession) -> None:
    """The outbox consumer writes notes on every ticket, including CID ones, and reads
    and marks the events without a ticket (system scope)."""
    await apply_system_scope(session)
