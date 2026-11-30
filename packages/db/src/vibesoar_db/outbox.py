"""The outbox writer's database check (migration 0040, FT-080, threat model F-OUTBOX-APPEND).

``outbox_append`` accepts an event from ``app_rw`` when:

- **system scope** (``vibesoar.system_scope = 'on'``, KNOTS' own writers): always, except
  that a **system kind** (:data:`SYSTEM_EVENT_TYPES`, :data:`SYSTEM_EVENT_PREFIXES`) also
  needs a registered system login once one is registered (:func:`register_system_login`);
- **outside system scope** (a person's request, or no scope at all): never a system kind;
  an event of a ticket (the aggregate, else ``payload.ticketId``) only when the session
  sees that ticket; and, once the session declares its actor (:data:`ACTOR_SETTING`, set
  next to the person's clearance by :func:`declare_actor`), only with that person or
  ``NULL`` (KNOTS itself) as ``actor_id``, never another person.

Who appends, and with which settings:

========================================  =============================================
Writer                                    Session settings when it appends
========================================  =============================================
API request (``kernel.events.emit``,      the person's scope (clearance, grants, the
domain services)                          declared actor), system scope off, kept over
                                          the request's commits and rollbacks until the
                                          request ends (``vibesoar_db.rls.keep_scope``,
                                          the request path's opt-in)
API sign-in role sync, access sweep,      system scope (``vibesoar_db.rls``)
identity reconciler, activity consumer
Auth event sink (sign-in, sign-out)       no scope (ticket-less events only)
End of a role activation (deactivation,   system scope in a savepoint of the caller's
expiry, sign-out; ``auth.activations``)   transaction (``vibesoar_db.rls.system_writes``):
                                          a privilege reduction is never refused
Worker tasks, canary, layers seals        system scope (``system_sessions``)
Demo and smoke seeds                      system scope as ``app_rw`` (``as_system_writer``)
========================================  =============================================

An event a person's request writes for someone else is KNOTS' (``actor_id`` ``NULL``),
never that other person's: for example the PAM steps that an approver's decision sets off
in ``vibesoar_api.access`` (the requester stays on the session row).

With one shared login (LT-C5) every setting is declared by the code that appends: the
checks stop a mistake (an event for a ticket a request merely names, an actor copied from
input), not code execution in the API. The login registration is the boundary: once the
worker connects with a login of its own and it is registered here, the API's login cannot
append a system kind even in system scope. Migrations and seeds (members of the owner
role) always may.
"""

from typing import Final

import psycopg
from sqlalchemy import Connection, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

ACTOR_SETTING: Final = "vibesoar.actor_id"

SYSTEM_EVENT_TYPES: Final = (
    "action_run.succeeded",
    "action_run.failed",
    "detection.alert_attached",
    "signal.canary_impersonation",
    "canary.integrity_violation",
    "canary.run_finished",
    "bronze.sealed",
    "bronze.purged",
    "cti.ingested",
)
"""The kinds only KNOTS' own system writers emit (the worker, the canary, the layers seals).
The latest migration that replaces ``outbox_system_kind`` (0060, AN-050's ``cti.ingested``)
holds a frozen copy; the schema test keeps them equal. A new kind here needs a migration
that replaces ``outbox_system_kind``."""
SYSTEM_EVENT_PREFIXES: Final = ("playbook.",)

_DECLARE_ACTOR: Final = text("SELECT set_config('vibesoar.actor_id', :actor, true)")


def is_system_kind(event_type: str) -> bool:
    """The same rule as the database's ``outbox_system_kind``."""
    return event_type in SYSTEM_EVENT_TYPES or event_type.startswith(SYSTEM_EVENT_PREFIXES)


async def declare_actor(session: AsyncSession, actor_id: str) -> None:
    """Declare the person this transaction acts for (``SET LOCAL``, ends with it).

    Call it with the person's row scope. From then on the database refuses an event of
    this transaction outside system scope whose ``actor_id`` is another person.
    """
    await session.execute(_DECLARE_ACTOR, {"actor": actor_id})


def declare_actor_sync(session: Session | Connection, actor_id: str) -> None:
    session.execute(_DECLARE_ACTOR, {"actor": actor_id})


def register_system_login(conn: psycopg.Connection[tuple[object, ...]], login: str) -> None:
    """Register ``login`` as a system writer of this database. Run as the owner.

    The first registration switches the system kinds from "system scope" to "system scope
    from a registered login (or the owner)". Idempotent.
    """
    conn.execute(
        "INSERT INTO outbox_system_logins (login) VALUES (%s) ON CONFLICT (login) DO NOTHING",
        (login,),
    )
