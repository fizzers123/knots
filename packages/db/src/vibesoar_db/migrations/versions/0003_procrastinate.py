"""Procrastinate 3.10.0 queue schema, vendored from the package.

Upgrading Procrastinate needs a new migration with its matching SQL migration files.

The schema SQL goes straight to psycopg without parameters: it contains ``:`` and ``%``
literals.

Revision ID: 0003
Revises: 0002
"""

from collections.abc import Sequence
from pathlib import Path

import psycopg
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMA_SQL = Path(__file__).parent.parent / "sql" / "procrastinate-3.10.0.sql"


def upgrade() -> None:
    driver = op.get_bind().connection.driver_connection
    if not isinstance(driver, psycopg.Connection):
        msg = "the Procrastinate migration needs the psycopg driver"
        raise TypeError(msg)
    driver.execute(SCHEMA_SQL.read_text(encoding="utf-8").encode())


def downgrade() -> None:
    op.execute(
        """
        DO $$
        DECLARE item record;
        BEGIN
            FOR item IN SELECT tablename FROM pg_tables
                WHERE schemaname = 'public' AND tablename LIKE 'procrastinate%' LOOP
                EXECUTE format('DROP TABLE IF EXISTS %I CASCADE', item.tablename);
            END LOOP;
            FOR item IN SELECT p.oid::regprocedure AS fn FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public' AND p.proname LIKE 'procrastinate%' LOOP
                EXECUTE format('DROP FUNCTION IF EXISTS %s CASCADE', item.fn);
            END LOOP;
            FOR item IN SELECT t.typname FROM pg_type t
                JOIN pg_namespace n ON n.oid = t.typnamespace
                WHERE n.nspname = 'public' AND t.typname LIKE 'procrastinate%'
                AND t.typtype IN ('e', 'c') LOOP
                EXECUTE format('DROP TYPE IF EXISTS %I CASCADE', item.typname);
            END LOOP;
        END
        $$
        """
    )
