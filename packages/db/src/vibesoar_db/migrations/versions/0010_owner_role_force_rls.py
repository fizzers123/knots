"""A separate owner role, FORCE row level security, ticket-scoped RLS (VS-011 review M6).

Refined by the VS-040 review (L1). Closes the "API connects as the owner" gap for good:

1. ``vibesoar_owner`` (NOLOGIN) owns every table, view, sequence, function and type in
   ``public``. Migrations run as a login that is a member of it, under ``SET LOCAL ROLE
   vibesoar_owner`` (``migrations/env.py``), so no runtime login owns anything. Default
   privileges for objects created by later migrations are granted ``FOR ROLE
   vibesoar_owner``, matching ``0002``.
2. ``FORCE ROW LEVEL SECURITY`` on ``tickets``, ``activity_entries`` and
   ``activity_entry_versions``: even the owner is filtered (defence in depth if a service
   is ever started with the migration credentials). Superusers and ``BYPASSRLS`` roles
   still bypass RLS; no service may use one (``vibesoar_db.rolecheck``).
3. ``action_runs``, ``access_sessions`` and ``outbox`` get RLS, enabled and forced, with
   policies ``TO app_rw`` only: a row is visible exactly when its ticket is (the subquery
   runs under the ``tickets`` policies of the same session). Outbox events without a
   ticket (auth, entity, seed) are visible only in system scope
   (``vibesoar.system_scope = 'on'``, set by KNOTS' own writers, never for a person).
   Appending is open to ``app_rw``; inserts therefore never use ``RETURNING`` (see
   ``OutboxEvent``). The audit writer (``audit_append``) reads and marks every event, so
   no event can be hidden from the hash chain. The owner and ``readonly`` see nothing in
   these three tables; backups use the ``BYPASSRLS`` role ``vibesoar_backup``
   (``docs/runbook.md``). ``entities`` and ``audit_log`` keep a documented residual risk
   (``docs/threat-model.md``).

The role is created when missing, which needs ``CREATEROLE`` once; otherwise create it
beforehand and grant it to the migration login.

``OUTBOX_VISIBLE``: an event is visible when its ticket is visible; every event in system
scope.

Every table, view, standalone sequence, function and type in public is handed to the owner
role. Extension members (pg_trgm) and sequences owned by a column stay as they are (the
latter follow their table). From here on, and for every later revision of this run, the
migration acts as the owner; objects created by later migrations get the same grants as in
0002.

``outbox_ticket_id`` is the ticket an outbox event belongs to (the aggregate, else
``payload.ticketId``); the activity consumer uses the same rule.

System scope: KNOTS' own writers (activity consumer, worker, reconciler, sweeps, seeds) set
``vibesoar.system_scope = 'on'`` next to ``max_classification = 'cid'`` for their
transaction (``vibesoar_db.rls``). A cid-cleared person never gets it.

``action_runs`` and ``access_sessions``: for ``app_rw`` members (the API, the worker and the
consumers), visible and writable exactly when their ticket is visible. ``outbox``:
``app_rw`` may append any event; reads and marks follow the ticket, events without a ticket
need system scope. The audit writer reads and marks everything.

Earlier revisions ran as the migration login; on downgrade, ownership stays with
``vibesoar_owner`` (harmless, the login is a member) and the role is kept like the others.

Revision ID: 0010
Revises: 0009
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER = "vibesoar_owner"
FORCED = ("tickets", "activity_entries", "activity_entry_versions")
TICKET_SCOPED = ("action_runs", "access_sessions", "outbox")

OUTBOX_VISIBLE = (
    "vibesoar_system_scope() OR EXISTS (SELECT 1 FROM tickets t "
    "WHERE t.id = outbox_ticket_id(aggregate_type, aggregate_id, payload))"
)


def owner_role_for_current_user(owner: str) -> str:
    """Create the owner role when missing and make the migration login a member of it.

    Roles and memberships are cluster-wide, and the whole upgrade is one transaction: a
    migration of another database on the same server may have created either and not yet
    committed. This one then waits for it and gets ``unique_violation`` (or
    ``duplicate_object`` once it is visible), which means the object exists: tolerated
    (AN-130). The ``IF`` checks stay, so a login without ``CREATEROLE`` passes when the
    role and the membership already exist."""
    return f"""
        DO $$ BEGIN
            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{owner}') THEN
                BEGIN
                    CREATE ROLE {owner} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
                EXCEPTION WHEN duplicate_object OR unique_violation THEN
                    NULL;
                END;
            END IF;
            IF NOT pg_has_role(current_user, '{owner}', 'MEMBER') THEN
                BEGIN
                    GRANT {owner} TO CURRENT_USER;
                EXCEPTION WHEN duplicate_object OR unique_violation THEN
                    NULL;
                END;
            END IF;
        END $$
        """


def upgrade() -> None:
    op.execute(owner_role_for_current_user(OWNER))
    op.execute(f"GRANT USAGE, CREATE ON SCHEMA public TO {OWNER}")

    op.execute(
        """
        DO $$
        DECLARE
            obj record;
            owner_oid oid := 'vibesoar_owner'::regrole;
        BEGIN
            FOR obj IN
                SELECT c.oid::regclass AS name, c.relkind
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
                  AND c.relowner <> owner_oid
                  AND NOT EXISTS (SELECT 1 FROM pg_depend d
                                  WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                                    AND d.deptype IN ('a', 'i', 'e'))
            LOOP
                EXECUTE format(
                    'ALTER %s %s OWNER TO vibesoar_owner',
                    CASE obj.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
                                     WHEN 'S' THEN 'SEQUENCE' WHEN 'f' THEN 'FOREIGN TABLE'
                                     ELSE 'TABLE' END,
                    obj.name);
            END LOOP;
            FOR obj IN
                SELECT p.oid::regprocedure AS name
                FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public' AND p.proowner <> owner_oid
                  AND NOT EXISTS (SELECT 1 FROM pg_depend d
                                  WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                                    AND d.deptype = 'e')
            LOOP
                EXECUTE format('ALTER ROUTINE %s OWNER TO vibesoar_owner', obj.name);
            END LOOP;
            FOR obj IN
                SELECT t.oid::regtype AS name
                FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
                WHERE n.nspname = 'public' AND t.typowner <> owner_oid
                  AND (t.typtype IN ('e', 'd')
                       OR (t.typtype = 'c'
                           AND (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c'))
                  AND NOT EXISTS (SELECT 1 FROM pg_depend d
                                  WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid
                                    AND d.deptype = 'e')
            LOOP
                EXECUTE format('ALTER TYPE %s OWNER TO vibesoar_owner', obj.name);
            END LOOP;
        END $$
        """
    )

    op.execute(f"SET LOCAL ROLE {OWNER}")

    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA public "
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw"
    )
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA public "
        "GRANT USAGE, SELECT ON SEQUENCES TO app_rw"
    )
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA public "
        "GRANT SELECT ON TABLES TO readonly"
    )

    op.execute(
        """
        CREATE FUNCTION outbox_ticket_id(aggregate_type text, aggregate_id text, payload jsonb)
        RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
            SELECT CASE WHEN aggregate_type = 'ticket' THEN aggregate_id
                        ELSE payload ->> 'ticketId' END
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION vibesoar_system_scope() RETURNS boolean
        LANGUAGE sql STABLE PARALLEL SAFE AS $$
            SELECT coalesce(current_setting('vibesoar.system_scope', true), '') = 'on'
        $$
        """
    )

    op.execute(
        "CREATE POLICY action_runs_by_ticket ON action_runs TO app_rw "
        "USING (EXISTS (SELECT 1 FROM tickets t WHERE t.id = action_runs.ticket_id))"
    )
    op.execute(
        "CREATE POLICY access_sessions_by_ticket ON access_sessions TO app_rw "
        "USING (EXISTS (SELECT 1 FROM tickets t WHERE t.id = access_sessions.ticket_id))"
    )

    op.execute("CREATE POLICY outbox_append ON outbox FOR INSERT TO app_rw WITH CHECK (true)")
    op.execute(
        "CREATE POLICY outbox_read_by_ticket ON outbox FOR SELECT TO app_rw "
        "USING (" + OUTBOX_VISIBLE + ")"
    )
    op.execute(
        "CREATE POLICY outbox_mark_by_ticket ON outbox FOR UPDATE TO app_rw "
        "USING (" + OUTBOX_VISIBLE + ") WITH CHECK (true)"
    )
    op.execute(
        "CREATE POLICY outbox_audit_writer ON outbox FOR SELECT TO audit_append USING (true)"
    )
    op.execute(
        "CREATE POLICY outbox_audit_mark ON outbox FOR UPDATE TO audit_append "
        "USING (true) WITH CHECK (true)"
    )

    for table in FORCED:
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    for table in TICKET_SCOPED:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")


def downgrade() -> None:
    for table in TICKET_SCOPED:
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    for table in FORCED:
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    for policy in (
        "outbox_audit_mark",
        "outbox_audit_writer",
        "outbox_mark_by_ticket",
        "outbox_read_by_ticket",
        "outbox_append",
    ):
        op.execute(f"DROP POLICY IF EXISTS {policy} ON outbox")
    op.execute("DROP POLICY IF EXISTS access_sessions_by_ticket ON access_sessions")
    op.execute("DROP POLICY IF EXISTS action_runs_by_ticket ON action_runs")
    op.execute("DROP FUNCTION IF EXISTS outbox_ticket_id(text, text, jsonb)")
    op.execute("DROP FUNCTION IF EXISTS vibesoar_system_scope()")
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA public "
        "REVOKE ALL ON TABLES FROM app_rw, readonly"
    )
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA public "
        "REVOKE ALL ON SEQUENCES FROM app_rw"
    )
    op.execute("SET LOCAL ROLE NONE")
