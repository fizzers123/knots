"""Demo scenario: Example Privatbank AG, Zurich (VS-041). See ``packages/db/README.md``.

Since LV-020 the seed writes the **migrated history** only (``live``): every work item
below SEC-INC-48213, tagged ``migrated-history``. The live demo reset
(``scripts/demo_reset.sh``) creates the rest through the mock world, the worker and the
operators, and the seed starts the ticket numbers at 48213 for it.

``seed(session)`` runs inside the caller's transaction (``vs-db seed demo`` opens one) and
is idempotent: reference data (users, groups, memberships, SLA policies, step providers)
is upserted, everything else is inserted only when missing (``ON CONFLICT DO NOTHING``),
so a second run changes nothing and work done during a demo is kept.

Audit: the seed never writes ``audit_log``; only the audit writer appends to the chain.
The seeded history (tickets, activity, approvals) predates the chain and gets no records
of its own. Instead the seed inserts one outbox event ``seed.applied`` (deterministic
event id, so only once), already marked as processed for the activity writer, which the
audit writer turns into one record: the bulk load itself is audited.
"""

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from vibesoar_db.models import START_TICKET_NUMBERS_AT
from vibesoar_db.rls import as_system_writer
from vibesoar_db.seed.demo import insider
from vibesoar_db.seed.demo.live import HISTORY, LIVE_START
from vibesoar_db.seed.demo.rows import TableRows, build

CHECK_VIOLATION = "23514"

__all__ = ["seed"]


def _write(session: Session, table: TableRows) -> None:
    if not table.rows:
        return
    stmt = insert(table.model).values(table.rows)
    if table.update:
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=list(table.conflict),
                set_={column: stmt.excluded[column] for column in table.update},
            )
        )
    else:
        session.execute(stmt.on_conflict_do_nothing(index_elements=list(table.conflict)))


def _start_live_numbers(session: Session) -> None:
    """The next new work item is SEC-INC-48213 (LIVE L5): the live numbers start right
    after the history. Owner only (``ticket_numbers_start_at``). Once a work item at or
    above the live start exists (a re-seed after the reset), the database refuses and
    the sequence is left alone: it never moves back over a used number."""
    savepoint = session.begin_nested()
    try:
        session.execute(START_TICKET_NUMBERS_AT, {"next": LIVE_START})
    except DBAPIError as error:
        savepoint.rollback()
        if getattr(error.orig, "sqlstate", None) != CHECK_VIOLATION:
            raise
    else:
        savepoint.commit()


def seed(session: Session) -> None:
    """Write the demo history.

    FORCE ROW LEVEL SECURITY (0010): the rows are written as app_rw in system scope, which
    sees and writes every classification and the ticket-less seed event. ``insider.link``
    writes what rows cannot (AN-026: the subject links, the legal hold). The live numbers
    are started after the system scope ends: the sequence belongs to the owner, and app_rw
    may only draw numbers from it."""
    with as_system_writer(session):
        for table in build():
            _write(session, table)
        insider.link(session, {t.id for t in HISTORY})
    _start_live_numbers(session)
