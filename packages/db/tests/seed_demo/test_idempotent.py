"""Acceptance: ``uv run vs-db seed demo`` is idempotent (same row counts and content)."""

import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from vibesoar_db.models import (
    ActivityEntry,
    AuditRecord,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.seed import run_scenario
from vibesoar_db.seed.demo import insider
from vibesoar_db.seed.demo.live import LIVE_START
from vibesoar_db.seed.demo.rows import build, highest_ticket_number

from .conftest import SeededDatabase, sequence_state
from .support import snapshot

SEEDED_TABLES = {table.model.__tablename__: len(table.rows) for table in build()}
MIGRATION_ROWS = {"assignment_groups": 1, "tags": 2}
"""Reference rows migration 0014 writes itself: the system team ``knots-canary`` and the
system tags ``testing`` and ``migrated-history`` (LV-001)."""


def test_second_run_leaves_every_table_identical(demo_db: SeededDatabase) -> None:
    assert demo_db.first == demo_db.second
    assert {k: len(v) for k, v in demo_db.first.items()} == {
        k: len(v) for k, v in demo_db.second.items()
    }


def test_first_run_writes_every_seeded_row(demo_db: SeededDatabase) -> None:
    """A table the rows leave untouched holds only the migration's rows and, AN-026, the
    subject links and the legal hold that ``insider.link`` writes after the rows."""
    counts = {name: len(rows) for name, rows in demo_db.first.items()}
    for table, expected in SEEDED_TABLES.items():
        extra = MIGRATION_ROWS.get(table, 0) + insider.LINKED_ROWS.get(table, 0)
        assert counts[table] == expected + extra, table
    untouched = set(counts) - set(SEEDED_TABLES)
    assert all(
        counts[t] == MIGRATION_ROWS.get(t, 0) + insider.LINKED_ROWS.get(t, 0) for t in untouched
    ), {t: counts[t] for t in untouched}


def test_installed_vs_db_command_is_idempotent(demo_db: SeededDatabase) -> None:
    command = Path(sys.executable).with_name("vs-db")
    result = subprocess.run(  # noqa: S603 fixed command from our own virtualenv
        [str(command), "seed", "demo"],
        env={**os.environ, "VIBESOAR_DATABASE_URL": demo_db.url},
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "seeded demo"
    assert snapshot(demo_db.engine) == demo_db.first


def test_seed_never_writes_the_audit_log(demo_db: SeededDatabase) -> None:
    assert demo_db.first["audit_log"] == []
    with Session(demo_db.engine) as session:
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == 0


def test_one_seed_event_for_the_audit_writer_and_none_for_the_feed(
    demo_db: SeededDatabase,
) -> None:
    with Session(demo_db.engine) as session:
        events = list(session.scalars(select(OutboxEvent)))
    assert len(events) == 1
    event = events[0]
    assert event.event_type == "seed.applied"
    assert event.actor_id == "vibesoar"
    assert event.activity_processed_at is not None
    assert event.audit_processed_at is None
    assert set(event.payload) == {"scenario", "version", "tickets", "entities"}


def test_demo_work_is_kept_and_reference_data_restored(demo_db: SeededDatabase) -> None:
    """A re-seed after a demo run fills gaps but never undoes work done in the demo."""
    with Session(demo_db.engine) as session:
        session.execute(
            update(Ticket).where(Ticket.id == "SEC-INC-48180").values(state="eradication")
        )
        session.add(
            ActivityEntry(
                ticket_id="SEC-INC-48180",
                kind="comment",
                actor_id="rkeller",
                text_md="Demo comment",
                classification="confidential",
            )
        )
        session.execute(update(User).where(User.id == "rkeller").values(display_name="Renamed"))
        session.execute(text("DELETE FROM ticket_sla_clocks WHERE ticket_id = 'SEC-INC-48180'"))
        run_scenario("demo", session)
        assert session.scalar(select(Ticket.state).where(Ticket.id == "SEC-INC-48180")) == (
            "eradication"
        )
        feed = session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.ticket_id == "SEC-INC-48180")
        )
        assert (
            feed
            == len([r for r in demo_db.first["activity_entries"] if r[1] == "SEC-INC-48180"]) + 1
        )
        assert session.scalar(select(User.display_name).where(User.id == "rkeller")) == (
            "R. Keller"
        )
        clocks = session.execute(
            text("SELECT count(*) FROM ticket_sla_clocks WHERE ticket_id = 'SEC-INC-48180'")
        ).scalar_one()
        assert clocks == 3
        session.rollback()
    assert snapshot(demo_db.engine) == demo_db.first


def test_live_numbers_start_right_after_the_history(demo_db: SeededDatabase) -> None:
    """A fresh database starts at 50000 (0014); the seed sets the next number to the live
    start, SEC-INC-48213 (LIVE L5), above every seeded one."""
    assert demo_db.sequence_before == (50000, False)
    assert sequence_state(demo_db.engine) == (LIVE_START, False)
    assert highest_ticket_number() < LIVE_START


def test_sequence_never_moves_back_over_a_live_number(demo_db: SeededDatabase) -> None:
    """setval is not transactional, so this test moves the sequence on purpose; it puts
    the live start back at the end. A re-seed after the live reset leaves the sequence
    untouched; with no live work item, a re-seed moves it back to the live start."""
    with Session(demo_db.engine) as session, session.begin():
        session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        session.execute(text("SELECT setval('ticket_number_seq', 48240, false)"))
        session.add(
            Ticket(
                id="SEC-INC-48240",
                type="incident",
                title="A live incident",
                state="new",
                priority="high",
                classification="internal",
                assignment_group_id="soc-l1",
                sla_policy_id="incident-high",
            )
        )
        session.flush()
        run_scenario("demo", session)
        state = session.execute(text("SELECT last_value, is_called FROM ticket_number_seq")).one()
        untouched = (48240, False)
        assert (int(state[0]), bool(state[1])) == untouched
        assert session.scalar(select(Ticket.state).where(Ticket.id == "SEC-INC-48240")) == "new"
        session.rollback()
    with demo_db.engine.begin() as connection:
        connection.exec_driver_sql("SELECT setval('ticket_number_seq', 100)")
    with Session(demo_db.engine) as session, session.begin():
        run_scenario("demo", session)
    assert sequence_state(demo_db.engine) == (LIVE_START, False)
    assert snapshot(demo_db.engine) == demo_db.first


def test_cid_ticket_is_hidden_from_a_non_owner_below_cid(demo_db: SeededDatabase) -> None:
    """Row level security applies to the seeded rows (NFR-07)."""
    with Session(demo_db.engine) as session:
        session.execute(text("SET LOCAL ROLE app_rw"))
        session.execute(text("SET LOCAL vibesoar.max_classification = 'confidential'"))
        visible = set(session.scalars(select(Ticket.id)))
        assert "SEC-INC-48180" in visible
        assert "SEC-INC-47702" not in visible
        session.execute(text("SET LOCAL vibesoar.max_classification = 'cid'"))
        assert "SEC-INC-47702" in set(session.scalars(select(Ticket.id)))
        session.rollback()
