import psycopg
import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Engine, inspect

from vibesoar_db.migrate import current_revision, downgrade, include_name, upgrade
from vibesoar_db.models import Base

pytestmark = pytest.mark.usefixtures("database_url")


def test_migrated_to_head(database_url: str, head: str) -> None:
    assert current_revision(database_url) == head


def test_models_match_the_migrated_schema(engine: Engine) -> None:
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"include_name": include_name})
        diff = compare_metadata(context, Base.metadata)
    assert diff == []


def test_every_section_4_table_exists(engine: Engine) -> None:
    tables = set(inspect(engine).get_table_names())
    expected = {
        "tickets", "assignment_groups", "step_providers", "entities", "edges", "provenance",
        "activity_entries", "action_runs", "approvals", "access_sessions",
        "reporting_obligations", "report_submissions", "outbox", "audit_log", "secrets_ref",
    }  # fmt: skip  # keeps related tables on one line
    assert expected <= tables


def test_queue_schema_exists(conn: psycopg.Connection[tuple[object, ...]]) -> None:
    row = conn.execute("SELECT to_regclass('procrastinate_jobs') IS NOT NULL").fetchone()
    assert row == (True,)


def test_secrets_ref_has_no_value_column(engine: Engine) -> None:
    columns = {c["name"] for c in inspect(engine).get_columns("secrets_ref")}
    assert columns.isdisjoint({"value", "secret", "password", "token", "credential"})


def test_downgrade_to_base_and_upgrade_again(database_url: str, head: str) -> None:
    downgrade("base", database_url)
    assert current_revision(database_url) is None
    upgrade(database_url)
    assert current_revision(database_url) == head


def test_0011_backfills_closed_at_and_keeps_updated_at(database_url: str) -> None:
    """Upgrading a database with work in it: closed tickets get their last update as
    ``closed_at``; nothing else changes."""
    downgrade("0010", database_url)
    dsn = database_url.replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(dsn) as conn:
        conn.execute("INSERT INTO assignment_groups VALUES ('mig-soc', 'SOC', 'detection')")
        conn.execute(
            "INSERT INTO tickets (id, type, title, state, priority, classification, "
            "assignment_group_id, created_at, updated_at) VALUES "
            "('SEC-INC-0901', 'incident', 'a', 'resolved', 'low', 'internal', 'mig-soc', "
            "'2026-01-01Z', '2026-01-05Z'), "
            "('SEC-INC-0902', 'incident', 'b', 'new', 'low', 'internal', 'mig-soc', "
            "'2026-01-01Z', NULL)"
        )
    upgrade(database_url)
    try:
        with psycopg.connect(dsn) as conn:
            rows = conn.execute(
                "SELECT id, updated_at = '2026-01-05Z'::timestamptz, "
                "closed_at = '2026-01-05Z'::timestamptz, closed_at IS NULL FROM tickets "
                "WHERE id LIKE 'SEC-INC-09%' ORDER BY id"
            ).fetchall()
        assert rows == [("SEC-INC-0901", True, True, False), ("SEC-INC-0902", None, None, True)]
    finally:
        with psycopg.connect(dsn) as conn:
            conn.execute("DELETE FROM tickets WHERE id LIKE 'SEC-INC-09%'")
            conn.execute("DELETE FROM assignment_groups WHERE id = 'mig-soc'")
