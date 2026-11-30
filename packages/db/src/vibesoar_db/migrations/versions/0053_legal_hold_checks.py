"""AN-024: legal holds take their evidence and every delete path obeys them (ADR 0029 IR7).

0050 made the hold records (``legal_holds``, ``legal_hold_objects``, tasks, releases) and
``legal_hold_active(kind, id)``. This revision adds what holding needs in the database.

The enrichment snapshot
    ``legal_hold_snapshots``: one row per held ticket and context section kind, a copy of
    the section (status, source, fetch time, message, data and its SHA-256, connector
    version, Bronze references) as it was when the hold was ordered. Append-only for
    everyone (``legal_hold_append_only``); **no** grant to ``app_rw`` or ``readonly``:
    only :func:`legal_hold_take` writes it, and no route reads it in this run.

``legal_hold_take(hold)`` (``SECURITY DEFINER``, ``EXECUTE`` for ``app_rw`` only)
    For an ``active`` or ``release_requested`` hold (an unknown hold and a released one
    are refused here, whatever the caller checked): records as ``bronze_row`` objects the
    Bronze rows of the held signals and the rows the held tickets' context sections were
    answered from (``context_sections.bronze_refs``), copies those still in
    ``bronze_events`` into ``bronze_evidence`` with their held ticket, snapshots the held
    tickets' context sections (``enrichment_snapshot`` objects, ``<ticket>:<kind>``), and
    returns the hold's object counts per kind. The API records the tickets, attachments,
    signals and action-run results itself, then calls it in the same transaction.

``bronze_purge`` (0027's, plus the hold)
    Before a day is dropped, the rows of that day that a hold holds (``bronze_row``
    objects of a hold not ``released``) are copied into ``bronze_evidence`` with their
    held ticket, canary rows included; the canary delete of the days that stay skips held
    rows. Everything else is 0027's, byte for byte in behaviour.

Delete guards (``BEFORE DELETE``, every login, the owner and cascades included)
    ``legal_hold_guard_<table>()`` raises ``legal_hold`` (``insufficient_privilege``) when
    ``legal_hold_active`` holds the row itself or its ticket:

    ============================  ========================================================
    Table                         Checks
    ============================  ========================================================
    ``tickets``                   ``ticket`` (the id)
    ``comment_attachments``       ``attachment`` (the id), then its ``ticket``
    ``signals``                   ``signal`` (the id), then its ``ticket`` (if linked)
    ``bronze_evidence``           ``bronze_row`` (the id), then its ``ticket``
    ``action_runs``               ``action_run_result`` (the id), then its ``ticket``
    ``context_sections``          its ``ticket`` (the enrichment refresh upserts, never
                                  deletes)
    ``activity_entries``          its ``ticket``
    ============================  ========================================================

    Each lookup is ``ix_legal_hold_objects_object`` (``object_kind``, ``object_id``).

    ``ck_legal_hold_objects_uuid_ids``: the ids of signals, Bronze rows, attachments and
    action runs are UUIDs, so the purge's join by ``object_id::uuid`` never fails on a
    malformed row.

Nothing is written. The downgrade restores 0027's ``bronze_purge`` (with its
``lock_timeout``) and drops the guards, the check, the function and the table; it refuses
while a snapshot exists or a hold that is not released holds a Bronze row (evidence the
older purge would drop).

``GUARDED`` rows are (table, object kind of the row itself, its id, the column naming its
ticket).

Revision ID: 0053
Revises: 0052 (AN-034, merged before this one).
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0053"
down_revision: str | None = "0052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER = "vibesoar_owner"
BRONZE_OWNER = "vibesoar.bronze_owner"
"""The setting under which the owner's policies on Bronze and signals hold (0021)."""
SNAPSHOTS = "legal_hold_snapshots"
TAKE_SIGNATURE = "legal_hold_take(text)"
PURGE_SIGNATURE = "bronze_purge(timestamptz, timestamptz)"
PURGE_LOCK_TIMEOUT = "2s"
"""0024's ``lock_timeout`` of ``bronze_purge``, kept across ``CREATE OR REPLACE``."""
HOLDING = "h.status <> 'released'"
UUID_KINDS = ("signal", "bronze_row", "attachment", "action_run_result")
UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

ITEM_COLUMN_LIST = (
    "received_at, id, source_id, connector_version, request_name, transport_id, event_kind, "
    "occurred_at, entity_ids, payload, payload_bytes, payload_sha256, payload_dropped, "
    "classification, testing, outcome, reason, step, flow_id, flow_version"
)
ITEM_COLUMN_SELECT = ", ".join("b." + c.strip() for c in ITEM_COLUMN_LIST.split(","))
"""The columns ``bronze_events`` and ``bronze_evidence`` share, as at 0027."""


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


HELD_ROW = (
    "EXISTS (SELECT 1 FROM legal_hold_objects o JOIN legal_holds h ON h.id = o.hold_id "
    "WHERE o.object_kind = 'bronze_row' AND o.object_id = b.id::text "
    "AND h.status <> 'released')"
)
"""``legal_hold_active('bronze_row', b.id)`` inlined (one index probe per row)."""

TAKE = f"""
CREATE FUNCTION legal_hold_take(p_hold_id text)
RETURNS TABLE (object_kind text, held bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_status text;
BEGIN
    SELECT h.status INTO v_status FROM legal_holds h WHERE h.id = p_hold_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown legal hold' USING ERRCODE = 'no_data_found';
    END IF;
    IF v_status = 'released' THEN
        RAISE EXCEPTION 'a released legal hold takes nothing'
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    PERFORM set_config('{BRONZE_OWNER}', 'on', true);
    -- The Bronze rows: of the held signals, and those the held tickets' context sections
    -- were answered from; only rows that exist (in the store or already as evidence).
    INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id)
    SELECT DISTINCT ON (c.id) p_hold_id, 'bronze_row', c.id::text, c.ticket_id
    FROM (
        SELECT o.object_id::uuid AS id, o.ticket_id
        FROM legal_hold_objects o
        WHERE o.hold_id = p_hold_id AND o.object_kind = 'signal'
        UNION ALL
        SELECT r.id, cs.ticket_id
        FROM legal_hold_objects o
        JOIN context_sections cs ON cs.ticket_id = o.object_id
        CROSS JOIN LATERAL unnest(cs.bronze_refs) AS r(id)
        WHERE o.hold_id = p_hold_id AND o.object_kind = 'ticket'
    ) c
    WHERE EXISTS (SELECT 1 FROM bronze_events b WHERE b.id = c.id)
       OR EXISTS (SELECT 1 FROM bronze_evidence e WHERE e.id = c.id)
    ORDER BY c.id, c.ticket_id
    ON CONFLICT DO NOTHING;
    -- Copied into the evidence at once (IR7), with the held ticket.
    INSERT INTO bronze_evidence ({ITEM_COLUMN_LIST}, ticket_id, held_at)
    SELECT DISTINCT ON (b.id) {ITEM_COLUMN_SELECT}, o.ticket_id, now()
    FROM legal_hold_objects o
    JOIN bronze_events b ON b.id = o.object_id::uuid
    WHERE o.hold_id = p_hold_id AND o.object_kind = 'bronze_row'
    ORDER BY b.id, b.received_at, o.ticket_id
    ON CONFLICT (id) DO NOTHING;
    -- The enrichment sections as they are now.
    INSERT INTO {SNAPSHOTS} (hold_id, ticket_id, kind, status, source, fetched_at, message,
                             data, data_sha256, connector_version, bronze_refs)
    SELECT p_hold_id, cs.ticket_id, cs.kind::text, cs.status::text, cs.source, cs.fetched_at,
           cs.message, cs.data, encode(sha256(convert_to(cs.data::text, 'UTF8')), 'hex'),
           cs.connector_version, cs.bronze_refs
    FROM legal_hold_objects o
    JOIN context_sections cs ON cs.ticket_id = o.object_id
    WHERE o.hold_id = p_hold_id AND o.object_kind = 'ticket'
    ON CONFLICT DO NOTHING;
    INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id)
    SELECT p_hold_id, 'enrichment_snapshot', s.ticket_id || ':' || s.kind, s.ticket_id
    FROM {SNAPSHOTS} s WHERE s.hold_id = p_hold_id
    ON CONFLICT DO NOTHING;
    PERFORM set_config('{BRONZE_OWNER}', '', true);
    RETURN QUERY
    SELECT o.object_kind::text, count(*)::bigint
    FROM legal_hold_objects o WHERE o.hold_id = p_hold_id
    GROUP BY 1 ORDER BY 1;
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input

BRONZE_PURGE = f"""
CREATE OR REPLACE FUNCTION bronze_purge(
    p_before timestamptz, p_testing_before timestamptz DEFAULT NULL
)
RETURNS TABLE (source_id text, day date, purged bigint, evidence bigint, testing bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    v_part record;
    v_day date;
    v_from timestamptz;
    v_to timestamptz;
BEGIN
    IF p_before IS NULL OR p_before > now() - interval '1 day' THEN
        RAISE EXCEPTION 'unlinked items are kept at least 1 day'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_testing_before IS NOT NULL AND p_testing_before > now() - interval '2 days' THEN
        RAISE EXCEPTION 'canary items are kept 2 days' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('{BRONZE_OWNER}', 'on', true);
    -- Canary rows of the days that stay (the dropped days go with their partition), with
    -- their outcomes; never a row a legal hold holds (AN-024).
    IF p_testing_before IS NOT NULL THEN
        DELETE FROM bronze_outcomes o USING bronze_events b
        WHERE b.id = o.item_id AND b.received_at = o.received_at AND b.testing
          AND b.received_at < p_testing_before AND b.received_at >= p_before
          AND NOT {HELD_ROW};
        RETURN QUERY
        WITH gone AS (
            DELETE FROM bronze_events b
            WHERE b.testing AND b.received_at < p_testing_before AND b.received_at >= p_before
              AND NOT {HELD_ROW}
            RETURNING b.source_id, b.received_at
        )
        SELECT g.source_id::text, (g.received_at AT TIME ZONE 'UTC')::date,
               0::bigint, 0::bigint, count(*)::bigint
        FROM gone g GROUP BY 1, 2;
    END IF;
    FOR v_part IN
        SELECT c.relname
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'bronze_events'::regclass
          AND c.relname ~ '^bronze_events_p[0-9]{{8}}$'
        ORDER BY c.relname
    LOOP
        v_day := to_date(substr(v_part.relname, 16), 'YYYYMMDD');
        v_from := v_day::timestamp AT TIME ZONE 'UTC';
        v_to := (v_day + 1)::timestamp AT TIME ZONE 'UTC';
        CONTINUE WHEN v_to > p_before;
        -- Held rows first (AN-024): kept as evidence with their held ticket, whether or
        -- not their signal is linked, canary rows included.
        INSERT INTO bronze_evidence ({ITEM_COLUMN_LIST}, ticket_id, held_at)
        SELECT DISTINCT ON (b.id) {ITEM_COLUMN_SELECT}, o.ticket_id, now()
        FROM legal_hold_objects o
        JOIN legal_holds h ON h.id = o.hold_id AND {HOLDING}
        JOIN bronze_events b ON b.id = o.object_id::uuid
        WHERE o.object_kind = 'bronze_row'
          AND b.received_at >= v_from AND b.received_at < v_to
        ORDER BY b.id, b.received_at, o.ticket_id
        ON CONFLICT (id) DO NOTHING;
        -- The evidence copy: rows of linked signals stay with their work item (LG7).
        INSERT INTO bronze_evidence ({ITEM_COLUMN_LIST}, ticket_id, held_at)
        SELECT {ITEM_COLUMN_SELECT},
               s.ticket_id, now()
        FROM bronze_events b
        JOIN signals s ON s.id = b.id AND s.ticket_id IS NOT NULL
        WHERE b.received_at >= v_from AND b.received_at < v_to AND NOT b.testing
        ON CONFLICT (id) DO NOTHING;
        -- The outcomes go with their day, except those of the items kept as evidence.
        DELETE FROM bronze_outcomes o
        WHERE o.received_at >= v_from AND o.received_at < v_to
          AND NOT EXISTS (SELECT 1 FROM bronze_evidence e WHERE e.id = o.item_id);
        RETURN QUERY
        SELECT b.source_id::text, v_day, count(*)::bigint,
               count(*) FILTER (WHERE EXISTS (
                   SELECT 1 FROM bronze_evidence e WHERE e.id = b.id
               ))::bigint,
               count(*) FILTER (WHERE b.testing)::bigint
        FROM bronze_events b
        WHERE b.received_at >= v_from AND b.received_at < v_to
        GROUP BY 1;
        EXECUTE format('ALTER TABLE bronze_events DETACH PARTITION %I', v_part.relname);
        EXECUTE format('DROP TABLE %I', v_part.relname);
    END LOOP;
    PERFORM set_config('{BRONZE_OWNER}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input

GUARDED: tuple[tuple[str, str | None, str, str | None], ...] = (
    ("tickets", "ticket", "id", None),
    ("comment_attachments", "attachment", "id", "ticket_id"),
    ("signals", "signal", "id", "ticket_id"),
    ("bronze_evidence", "bronze_row", "id", "ticket_id"),
    ("action_runs", "action_run_result", "id", "ticket_id"),
    ("context_sections", None, "ticket_id", "ticket_id"),
    ("activity_entries", None, "id", "ticket_id"),
)
"""Every table whose rows a hold freezes; see the module doc."""


def _guard(table: str, kind: str | None, id_column: str, ticket_column: str | None) -> str:
    checks: list[str] = []
    if kind is not None:
        checks.append(f"legal_hold_active('{kind}', OLD.{id_column}::text)")
    if ticket_column is not None:
        checks.append(
            f"(OLD.{ticket_column} IS NOT NULL "
            f"AND legal_hold_active('ticket', OLD.{ticket_column}::text))"
        )
    return f"""
CREATE FUNCTION legal_hold_guard_{table}() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF {" OR ".join(checks)} THEN
        RAISE EXCEPTION 'legal_hold' USING ERRCODE = 'insufficient_privilege',
            DETAIL = '{table} row held by a legal hold';
    END IF;
    RETURN OLD;
END
$$
"""


DOWNGRADE_REFUSED = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {SNAPSHOTS})
       OR EXISTS (
           SELECT 1 FROM legal_hold_objects o JOIN legal_holds h ON h.id = o.hold_id
           WHERE o.object_kind = 'bronze_row' AND {HOLDING}
       ) THEN
        RAISE EXCEPTION 'legal holds hold snapshots or Bronze rows: 0053 is not downgraded '
            'over evidence' USING ERRCODE = 'object_in_use';
    END IF;
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input


def _snapshots() -> None:
    op.create_table(
        SNAPSHOTS,
        sa.Column("hold_id", sa.String(length=16), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=40), nullable=False),
        sa.Column("source", sa.String(length=64), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("message", sa.String(length=500), nullable=True),
        sa.Column("data", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("data_sha256", sa.String(length=64), nullable=False),
        sa.Column("connector_version", sa.Integer(), nullable=True),
        sa.Column(
            "bronze_refs",
            postgresql.ARRAY(sa.Uuid()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "taken_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint(
            "data_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_legal_hold_snapshots_data_sha256_hex")
        ),
        sa.ForeignKeyConstraint(
            ["hold_id"],
            ["legal_holds.id"],
            name=op.f("fk_legal_hold_snapshots_hold_id_legal_holds"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_legal_hold_snapshots_ticket_id_tickets")
        ),
        sa.PrimaryKeyConstraint(
            "hold_id", "ticket_id", "kind", name=op.f("pk_legal_hold_snapshots")
        ),
    )
    op.execute(
        f"CREATE TRIGGER {SNAPSHOTS}_guard BEFORE UPDATE OR DELETE ON {SNAPSHOTS} "
        "FOR EACH ROW EXECUTE FUNCTION legal_hold_append_only()"
    )
    op.execute(f"REVOKE ALL ON {SNAPSHOTS} FROM PUBLIC, app_rw, readonly")


def upgrade() -> None:
    op.create_check_constraint(
        op.f("ck_legal_hold_objects_uuid_ids"),
        "legal_hold_objects",
        f"object_kind NOT IN ({_in(UUID_KINDS)}) OR object_id ~ '{UUID_PATTERN}'",
    )
    _snapshots()
    op.execute(TAKE)
    op.execute(f"REVOKE ALL ON FUNCTION {TAKE_SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {TAKE_SIGNATURE} TO app_rw")
    op.execute(BRONZE_PURGE)
    op.execute(f"ALTER FUNCTION {PURGE_SIGNATURE} SET lock_timeout = '{PURGE_LOCK_TIMEOUT}'")
    for table, kind, id_column, ticket_column in GUARDED:
        op.execute(_guard(table, kind, id_column, ticket_column))
        op.execute(f"REVOKE ALL ON FUNCTION legal_hold_guard_{table}() FROM PUBLIC")
        op.execute(
            f"CREATE TRIGGER {table}_legal_hold BEFORE DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION legal_hold_guard_{table}()"
        )


def _purge_0027() -> str:
    """0027's ``bronze_purge`` (already ``CREATE OR REPLACE``), which the downgrade restores."""
    path = Path(__file__).with_name("0027_notebooks.py")
    spec = importlib.util.spec_from_file_location("vibesoar_db_migration_0027", path)
    if spec is None or spec.loader is None:
        msg = f"cannot load {path.name}"
        raise RuntimeError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    value = getattr(module, "BRONZE_PURGE")  # noqa: B009 a module loaded by path
    if not isinstance(value, str):
        msg = f"{path.name}: BRONZE_PURGE is not SQL"
        raise TypeError(msg)
    return value


def downgrade() -> None:
    op.execute(DOWNGRADE_REFUSED)
    for table, *_ in reversed(GUARDED):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_legal_hold ON {table}")
        op.execute(f"DROP FUNCTION IF EXISTS legal_hold_guard_{table}()")
    op.execute(_purge_0027())
    op.execute(f"ALTER FUNCTION {PURGE_SIGNATURE} SET lock_timeout = '{PURGE_LOCK_TIMEOUT}'")
    op.execute(f"DROP FUNCTION IF EXISTS {TAKE_SIGNATURE}")
    op.drop_table(SNAPSHOTS)
    op.drop_constraint(op.f("ck_legal_hold_objects_uuid_ids"), "legal_hold_objects", type_="check")
