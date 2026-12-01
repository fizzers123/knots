"""Database roles, append-only audit log and prepared row level security.

- ``app_rw``: read and write business tables. No writes to ``audit_log``.
- ``audit_append``: insert and read ``audit_log``, mark outbox rows audited. Nothing else.
- ``readonly``: select only.

The roles are NOLOGIN groups; deployments grant them to login users. Row level security
policies on classified tables are created here but stay disabled until VS-011.

``app_rw`` gets the business tables, now and in later migrations; ``audit_append`` is the
audit writer (VS-012); ``readonly`` is for reporting and break-glass inspection.

``audit_log`` is append-only, even for the table owner (NFR-06). Retention is handled by
exporting and dropping whole partitions later, never by row deletes.

Row level security is prepared (NFR-07): the API sets ``vibesoar.max_classification`` per
transaction; VS-011 adds grants for explicit need-to-know and enables RLS.

The downgrade keeps the roles: they are cluster-wide and may be used by other databases.

Revision ID: 0002
Revises: 0001
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLES = ("app_rw", "audit_append", "readonly")
CLASSIFIED_TABLES = ("tickets", "activity_entries")


def create_role_once(role: str) -> str:
    """Create the NOLOGIN group role when missing.

    Roles are cluster-wide, and the whole upgrade is one transaction: a migration of
    another database on the same server (parallel test workers) may have created the role
    and not yet committed. This one then waits for it and gets ``unique_violation`` (or
    ``duplicate_object`` once it is visible), which means the role exists: tolerated
    (AN-130). The ``IF NOT EXISTS`` stays, so a login without ``CREATEROLE`` passes when
    the role already exists."""
    return f"""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN
                BEGIN
                    CREATE ROLE {role} NOLOGIN;
                EXCEPTION WHEN duplicate_object OR unique_violation THEN
                    NULL;
                END;
            END IF;
        END $$
        """


def upgrade() -> None:
    for role in ROLES:
        op.execute(create_role_once(role))

    op.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
    op.execute("GRANT USAGE ON SCHEMA public TO app_rw, audit_append, readonly")

    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw")
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_rw")
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw"
    )
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO app_rw"
    )
    op.execute("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_log FROM app_rw")
    op.execute("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON alembic_version FROM app_rw")

    op.execute("GRANT SELECT, INSERT ON audit_log TO audit_append")
    op.execute("GRANT SELECT ON outbox TO audit_append")
    op.execute("GRANT UPDATE (audit_processed_at) ON outbox TO audit_append")

    op.execute("GRANT SELECT ON ALL TABLES IN SCHEMA public TO readonly")
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO readonly")
    op.execute("REVOKE SELECT ON secrets_ref FROM readonly")

    op.execute(
        """
        CREATE FUNCTION audit_log_reject_change() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change()"
    )
    op.execute(
        "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
        "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_reject_change()"
    )

    op.execute(
        """
        CREATE FUNCTION classification_rank(classification text) RETURNS integer
        LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
            SELECT CASE classification
                WHEN 'internal' THEN 1
                WHEN 'confidential' THEN 2
                WHEN 'cid' THEN 3
            END
        $$
        """
    )
    for table in CLASSIFIED_TABLES:
        op.execute(
            f"CREATE POLICY {table}_by_classification ON {table} "
            "USING (classification_rank(classification) <= classification_rank("
            "coalesce(current_setting('vibesoar.max_classification', true), 'internal')))"
        )


def downgrade() -> None:
    for table in CLASSIFIED_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_by_classification ON {table}")
    op.execute("DROP FUNCTION IF EXISTS classification_rank(text)")
    op.execute("DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log")
    op.execute("DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS audit_log_reject_change()")
    op.execute(
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM app_rw, readonly"
    )
    op.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM app_rw")
    for role in ROLES:
        op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}")
        op.execute(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {role}")
        op.execute(f"REVOKE ALL ON SCHEMA public FROM {role}")
