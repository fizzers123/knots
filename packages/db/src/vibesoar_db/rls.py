"""Row level security scopes for a transaction (migrations 0004 and 0010, NFR-07).

The policies read three transaction-local settings (``set_config(..., true)``, the same
as ``SET LOCAL``), so a pooled connection never carries them to the next transaction:

- ``vibesoar.max_classification``: the clearance (``internal`` when unset),
- ``vibesoar.ticket_grants``: comma separated ticket ids readable by explicit grant,
- ``vibesoar.system_scope``: ``on`` only for KNOTS' own writers (activity consumer,
  worker, identity reconciler, access sweeps, seeds). It reveals outbox events without a
  ticket (auth, entity, seed) and every signal. A cid-cleared *person* never gets it.
- ``vibesoar.unlinked_signals`` (migration 0011): ``on`` for a person the policy allows to
  triage signals that are not linked to a work item yet
  (``vibesoar_policy.may_read_unlinked_signals``).
  Never for ``platform_admin``, who gets counts only through ``signal_stats()``.

Person scopes are set by ``vibesoar_api.authz.apply_row_security``. System writers use
:func:`apply_system_scope` (async), :func:`apply_system_scope_sync` or
:func:`system_sessions`, which scopes every transaction of its sessions.

**A request may keep its scope over its own commits and rollbacks** (FT-080). The settings
end with the transaction, but a request goes on after a ``commit()`` (FT-002: routes commit
before they answer) or a ``rollback()`` (an audited refusal). Without its scope the next
transaction would read as nobody (clearance ``internal``, no grants: reads fail closed) and
append as nobody (the outbox check of migration 0040 then refuses an event of a
confidential ticket). Keeping is the **request path's explicit opt-in**, never a side
effect of scoping: :func:`keep_scope` records the person's settings on the session
(``Session.info``), and every later top-level transaction of that session starts with them
again (``after_begin``), **until** :func:`end_kept_scope`, which the request's session
dependency calls when the request ends, on success and on error
(``vibesoar_api.kernel.db.get_session``, ``vibesoar_api.authz.get_authorized_session``).
A session used after its request, or scoped outside a request, starts its next transaction
unscoped. A savepoint never re-applies them: it inherits its transaction's settings, and a
system scope switched on inside a savepoint still ends with it. A system scope set with
:func:`apply_system_scope` is never kept: it ends with its transaction, and the next one
starts in the kept person scope (or in none).

**KNOTS' own writes inside a person's transaction** (FT-080): :func:`system_writes` (and
:func:`system_writes_sync`) run a block in a savepoint in system scope, flush its writes and
set the transaction's scope back before the savepoint is released (a released savepoint
keeps its settings in the transaction). On an error the savepoint is rolled back with its
writes and its scope. The declared actor is left as it was. For bookkeeping that must never
be refused by the person's scope: the end of a role activation (``vibesoar_api.auth``).

Policies bind only roles without ``BYPASSRLS``; since ``0010`` they are forced on the
owner too, and ``action_runs``, ``access_sessions`` and ``outbox`` have policies for
``app_rw`` only. Seeds therefore write as ``app_rw`` (:func:`as_system_writer`).
"""

from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from typing import Final

from sqlalchemy import Connection, Select, event, func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session, SessionTransaction

MAX_CLASSIFICATION: Final = "vibesoar.max_classification"
TICKET_GRANTS: Final = "vibesoar.ticket_grants"
SYSTEM_SCOPE: Final = "vibesoar.system_scope"
UNLINKED_SIGNALS: Final = "vibesoar.unlinked_signals"
APP_ROLE: Final = "app_rw"

SYSTEM_SCOPE_SQL: Final = text(
    "SELECT set_config('vibesoar.max_classification', 'cid', true), "
    "set_config('vibesoar.ticket_grants', '', true), "
    "set_config('vibesoar.system_scope', 'on', true)"
)


async def apply_system_scope(session: AsyncSession) -> None:
    """Scope the current transaction of ``session`` to the system writer.

    Never use this in a request on behalf of a user.
    """
    await session.execute(SYSTEM_SCOPE_SQL)


def apply_system_scope_sync(session: Session | Connection) -> None:
    session.execute(SYSTEM_SCOPE_SQL)


_WRITER_SETTINGS: Final = (MAX_CLASSIFICATION, TICKET_GRANTS, SYSTEM_SCOPE)
_UNSET: Final = {MAX_CLASSIFICATION: "internal", TICKET_GRANTS: "", SYSTEM_SCOPE: ""}
"""What an unset setting is set back as: the meaning the policies give a missing value."""
_READ_WRITER_SETTINGS: Final = select(*(func.current_setting(n, True) for n in _WRITER_SETTINGS))


def _set_back(values: Sequence[object]) -> Select[tuple[str, ...]]:
    return select(
        *(
            func.set_config(n, v if isinstance(v, str) and v else _UNSET[n], True)
            for n, v in zip(_WRITER_SETTINGS, values, strict=True)
        )
    )


@asynccontextmanager
async def system_writes(session: AsyncSession) -> AsyncIterator[None]:
    """Write as KNOTS' system writer inside any transaction of ``session``, then give the
    transaction back its own scope (see the module doc). Pending writes from before the
    block are flushed first, in the caller's scope."""
    async with session.begin_nested():
        before = (await session.execute(_READ_WRITER_SETTINGS)).one()
        await apply_system_scope(session)
        yield
        await session.flush()
        await session.execute(_set_back(tuple(before)))


@contextmanager
def system_writes_sync(session: Session) -> Iterator[None]:
    """:func:`system_writes` for a synchronous session."""
    with session.begin_nested():
        before = session.execute(_READ_WRITER_SETTINGS).one()
        apply_system_scope_sync(session)
        yield
        session.flush()
        session.execute(_set_back(tuple(before)))


UNLINKED_SIGNALS_SQL: Final = text("SELECT set_config('vibesoar.unlinked_signals', 'on', true)")


async def allow_unlinked_signals(session: AsyncSession) -> None:
    """Let the current transaction read signals without a work item (0011).

    Call it only after ``vibesoar_policy`` allowed the person to read unlinked signals.
    The classification cap of ``vibesoar.max_classification`` still applies.
    """
    await session.execute(UNLINKED_SIGNALS_SQL)


@dataclass(frozen=True)
class KeptScope:
    """Settings re-applied at the start of every later transaction of one session."""

    settings: tuple[tuple[str, str], ...]


_KEPT_SCOPE: Final = "vibesoar.kept_scope"


def _sync(session: AsyncSession | Session) -> Session:
    return session.sync_session if isinstance(session, AsyncSession) else session


def keep_scope(session: AsyncSession | Session, settings: Mapping[str, str]) -> None:
    """Keep ``settings`` until :func:`end_kept_scope`: every later top-level transaction
    of ``session`` starts with them (``set_config(..., true)``). Set them for the current
    transaction first; this only carries them over ``commit()`` and ``rollback()``.

    Only for a request's session, whose dependency ends the kept scope with the request."""
    _sync(session).info[_KEPT_SCOPE] = KeptScope(tuple(sorted(settings.items())))


def end_kept_scope(session: AsyncSession | Session) -> None:
    """End what :func:`keep_scope` kept: the next transaction of ``session`` starts
    unscoped. The current transaction keeps its own settings until it ends. Idempotent."""
    _sync(session).info.pop(_KEPT_SCOPE, None)


def kept_scope(session: AsyncSession | Session) -> KeptScope | None:
    """The scope :func:`keep_scope` recorded on ``session``, if any."""
    kept = _sync(session).info.get(_KEPT_SCOPE)
    return kept if isinstance(kept, KeptScope) else None


def restore_kept_scope(session: AsyncSession | Session, kept: KeptScope | None) -> None:
    """Put back what :func:`kept_scope` returned earlier (``None``: keep nothing)."""
    if kept is None:
        end_kept_scope(session)
    else:
        _sync(session).info[_KEPT_SCOPE] = kept


@event.listens_for(Session, "after_begin")
def _reapply_kept_scope(
    session: Session, transaction: SessionTransaction, connection: Connection
) -> None:
    """Sets the kept scope again at the start of each outer transaction. A savepoint is
    left alone: it has its transaction's settings."""
    if transaction.nested:
        return
    kept = session.info.get(_KEPT_SCOPE)
    if isinstance(kept, KeptScope) and kept.settings:
        connection.execute(select(*(func.set_config(n, v, True) for n, v in kept.settings)))


class SystemScopedSession(Session):
    """A session whose every transaction starts in system scope."""


@event.listens_for(SystemScopedSession, "after_begin")
def _scope_transaction(
    session: Session, transaction: SessionTransaction, connection: Connection
) -> None:
    connection.execute(SYSTEM_SCOPE_SQL)


def system_sessions(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Sessions for a system process (the worker): each transaction in system scope."""
    return async_sessionmaker(
        engine, expire_on_commit=False, sync_session_class=SystemScopedSession
    )


@contextmanager
def as_system_writer(session: Session) -> Iterator[None]:
    """Write business data as ``app_rw`` in system scope for the rest of this block.

    For seeds: the migration login may own the tables, but under ``FORCE ROW LEVEL
    SECURITY`` only ``app_rw`` has policies on ``action_runs``, ``access_sessions`` and
    ``outbox``. The login must be allowed to ``SET ROLE app_rw`` (a member, or the
    development superuser). The role is restored afterwards; the settings end with the
    transaction.
    """
    session.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))
    apply_system_scope_sync(session)
    yield
    session.execute(text("SET LOCAL ROLE NONE"))
