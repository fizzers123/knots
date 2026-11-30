"""LY-001: Bronze, Silver, Gold and an optional lakehouse backend (ADR 0019).

Bronze (forced row level security; LAYERS L4 to L7, L16; LG5, LG6)
    ``bronze_events``: one row per item the signal intake committed, as the connector
    produced it (canonical JSON in ``payload``, ``text`` with ``lz4`` compression, and its
    SHA-256), with the outcome of the Silver step and the versions that produced and read
    it. Range-partitioned by UTC day on ``received_at``; primary key ``(received_at, id)``
    (PostgreSQL needs the partition key in it), ``id`` indexed on every partition for
    lineage. The partitions are ``bronze_events_p<yyyymmdd>``, created by
    ``bronze_ensure_partitions()`` (7 days ahead here, then daily by the retention task);
    nobody but the owner has any privilege on a partition itself, and each has forced row
    level security without a policy, so only the parent's policies ever apply.
    Content is insert-only for everyone (trigger): only ``shipped_at`` moves, once, from
    ``NULL`` to a time. ``app_rw`` may insert, read and update ``shipped_at``; it never
    deletes or truncates, and it cannot detach or drop a partition (not the owner).
    Rows are seen by ``app_rw`` in system scope, or one linked row at a time through the
    raw view: ``vibesoar.bronze_raw`` names the item id, the row's classification is within
    the caller's clearance, and its signal is linked to a work item the caller sees
    (``signals`` and ``tickets`` row level security). Unlinked rows are never readable by
    a person; ``readonly`` reads nothing.
    ``bronze_evidence``: the rows of linked signals, copied at purge time with their work
    item (``ticket_id``, ``held_at``) and kept as long as it (deleted only with the work
    item: a work item's deletion, or a ``TRUNCATE tickets ... CASCADE`` by the owner,
    takes its evidence along). Insert-only, never deleted or truncated by ``app_rw``; the
    same policies, the work item named by the row itself.
    ``bronze_seals``: per source and hour the count and the root hash, with the outbox
    event of its ``bronze.sealed`` audit record; append-only even for the owner.
    ``bronze_counters``: per source and hour, counts only (no RLS); they never go down.

Functions (``SECURITY DEFINER``, fixed ``search_path``, ``EXECUTE`` for ``app_rw`` only)
    ``bronze_stats(from, to)``: counts per source and UTC day for ``platform_admin``,
    ``soc_lead`` and ``auditor`` without system scope, like ``signal_stats()``; canary rows
    count nowhere; at most 92 days.
    ``bronze_lineage(ids)``: the metadata of at most 500 items (never the payload, the
    transport id or the entity ids), for items of linked signals and of the detection tap
    only, with whether their hour is sealed and whether they are kept as evidence.
    ``bronze_purge(before, testing_before)``: copies the rows of linked signals of every
    whole day before ``before`` into ``bronze_evidence``, then detaches and drops those
    partitions; deletes canary rows before ``testing_before``. ``before`` is at least one
    day ago and ``testing_before`` at least two (the bounds of LG7). Returns counts per
    source and day.
    ``bronze_ensure_partitions(from, days)``: creates the missing daily partitions of
    ``[from, from + days)``, at most 31 at once, from 90 days back to 8 days ahead.
    The owner reads Bronze and signals inside these functions only, through policies that
    hold while ``vibesoar.bronze_owner`` is ``on``; the functions set it around their
    statements and clear it before they return, and the policies name the owner alone.

Layer backends (no business data, so no RLS; LAYERS L10 to L14, LG11)
    ``layer_conformance_reports``: signed reports, append-only even for the owner.
    ``layer_backends``: activations and deactivations, append-only even for the owner. An
    activation names a passing, signature-verified deployment report of exactly its
    backend, adapter version and configuration hash, uploaded by the requester (trigger),
    another activating admin, an owner approver who is neither, and an ``SVC-REQ`` change
    item; ``builtin`` is never switched (CHECKs). ``layer_shipments``: one file shipped,
    idempotent by backend, source, first and last id and hash; only the reconciliation is
    written later, once. ``reprocess_runs``: request, decision (never by the requester),
    status machine ``REPROCESS_TRANSITIONS`` and counts that never go down (trigger).

Columns
    ``shadow_runs.recorded``, ``window_from``, ``window_to`` (a recorded window within the 7
    days before the run started); ``signal_flow_origins.reprocessed``; ``decisions.input_refs``
    (a JSON array of at most 64 ids, written at insert only); ``context_sections
    .connector_version``. ``approvals.subject_type`` gains ``layer_backend``.

People, work items and flow versions are referenced by value, without foreign keys, as in
0019 and 0020 (so the existing truncating test fixtures of ``flow_versions`` stay valid);
``bronze_evidence.ticket_id`` follows its work item (cascade).

Value sets are frozen as at this revision: a migration never imports live enums.

Bronze gets forced row level security, the raw view and the owner's functions. Its
partitions cover today and 7 days ahead (UTC); the retention task keeps the window moving.

The downgrade drops the parent tables: partitions go with their parent, the triggers with
their tables.

Revision ID: 0021
Revises: 0020 (connectors and actions as versioned content)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER = "vibesoar_owner"
OWNER_SETTING = "vibesoar.bronze_owner"
RAW_SETTING = "vibesoar.bronze_raw"

OUTCOMES = ("emitted", "ignored", "rejected", "duplicate")
STEPS = ("flow", "builtin", "builtin:detection")
DROPPED = ("budget",)
CLASSIFICATIONS = ("internal", "confidential", "cid")
TRANSPORT_REJECTS = ("transport_schema", "too_deep", "oversize")
ACTIVATION_KINDS = ("activate", "deactivate")
ENVIRONMENTS = ("ci", "deployment")
REPROCESS_REASONS = ("vendor_schema_change", "flow_defect", "intake_limit")
REPROCESS_STATUSES = ("requested", "approved", "rejected", "running", "finished", "failed")
REPROCESS_TRANSITIONS = {
    "requested": ("approved", "rejected"),
    "approved": ("running", "failed"),
    "running": ("finished", "failed"),
    "rejected": (),
    "finished": (),
    "failed": (),
}
"""``vibesoar_contracts.layers.REPROCESS_TRANSITIONS`` as at this revision."""
SUBJECT_TYPES_0020 = (
    "ticket",
    "action_run",
    "access_session",
    "config_version",
    "connector_version",
)
SUBJECT_TYPES = (*SUBJECT_TYPES_0020, "layer_backend")

SHA256 = "^[0-9a-f]{64}$"
CONNECTOR_ID = "^[a-z][a-z0-9_-]{1,63}$"
CHANGE_ITEM = "^SVC-REQ-[0-9]{4,9}$"
REASON = "^[a-z][a-z0-9_]{1,39}$"
MAX_ITEM_BYTES = 64 * 1024
MAX_LINEAGE_IDS = 500

REPROCESS_COLUMNS = (
    "status",
    "decided_by",
    "decided_at",
    "decision_note",
    "started_at",
    "ended_at",
    "items_selected",
    "signals_stored",
    "duplicates",
    "rejected_again",
    "batches",
    "error_summary",
)
"""The only columns of ``reprocess_runs`` that ``app_rw`` may update."""
COUNTER_COLUMNS = ("stored", "bytes", "dropped_budget", "shipped", "gaps")
TABLES = (
    "bronze_seals",
    "bronze_counters",
    "layer_conformance_reports",
    "layer_backends",
    "layer_shipments",
    "reprocess_runs",
)
"""The new tables without row level security (counts and platform metadata)."""


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def _transition_sql() -> str:
    pairs = [f"('{a}', '{b}')" for a, targets in REPROCESS_TRANSITIONS.items() for b in targets]
    return ", ".join(pairs)


def _item_columns(table: str) -> str:
    """The columns ``bronze_events`` and ``bronze_evidence`` share, with their CHECKs."""
    return f"""
    received_at timestamptz NOT NULL,
    id uuid NOT NULL,
    source_id varchar(64) NOT NULL,
    connector_version integer,
    request_name varchar(64),
    transport_id varchar(200) NOT NULL,
    event_kind varchar(64) NOT NULL,
    occurred_at timestamptz NOT NULL,
    entity_ids jsonb DEFAULT '[]'::jsonb NOT NULL,
    payload text COMPRESSION lz4,
    payload_bytes integer NOT NULL,
    payload_sha256 varchar(64) NOT NULL,
    payload_dropped varchar(40),
    classification varchar(40) NOT NULL,
    testing boolean DEFAULT false NOT NULL,
    outcome varchar(40) NOT NULL,
    reason varchar(40),
    step varchar(40) NOT NULL,
    flow_id varchar(64),
    flow_version integer,
    CONSTRAINT ck_{table}_source_id_format CHECK (source_id ~ '{CONNECTOR_ID}'),
    CONSTRAINT ck_{table}_connector_version_positive
        CHECK (connector_version IS NULL OR connector_version >= 1),
    CONSTRAINT ck_{table}_entity_ids_array
        CHECK (jsonb_typeof(entity_ids) = 'array' AND jsonb_array_length(entity_ids) <= 100),
    CONSTRAINT ck_{table}_payload_bytes_range
        CHECK (payload_bytes BETWEEN 0 AND {MAX_ITEM_BYTES}),
    CONSTRAINT ck_{table}_payload_bytes_exact
        CHECK (payload IS NULL OR octet_length(payload) = payload_bytes),
    CONSTRAINT ck_{table}_payload_sha256_hex CHECK (payload_sha256 ~ '{SHA256}'),
    CONSTRAINT ck_{table}_bronze_payload_dropped CHECK (payload_dropped IN ({_in(DROPPED)})),
    CONSTRAINT ck_{table}_dropped_has_no_payload
        CHECK ((payload IS NULL) = (payload_dropped IS NOT NULL)),
    CONSTRAINT ck_{table}_classification CHECK (classification IN ({_in(CLASSIFICATIONS)})),
    CONSTRAINT ck_{table}_bronze_outcome CHECK (outcome IN ({_in(OUTCOMES)})),
    CONSTRAINT ck_{table}_reason_when_rejected
        CHECK ((outcome = 'rejected') = (reason IS NOT NULL)),
    CONSTRAINT ck_{table}_reason_format CHECK (reason ~ '{REASON}'),
    CONSTRAINT ck_{table}_no_transport_rejects
        CHECK (reason IS NULL OR reason NOT IN ({_in(TRANSPORT_REJECTS)})),
    CONSTRAINT ck_{table}_bronze_step CHECK (step IN ({_in(STEPS)})),
    CONSTRAINT ck_{table}_flow_step_names_the_flow
        CHECK ((step = 'flow') = (flow_id IS NOT NULL)
               AND (flow_id IS NULL) = (flow_version IS NULL)
               AND (flow_version IS NULL OR flow_version >= 1))
    """


BRONZE_EVENTS = f"""
CREATE TABLE bronze_events (
    {_item_columns("bronze_events")},
    shipped_at timestamptz,
    CONSTRAINT ck_bronze_events_shipped_after_received
        CHECK (shipped_at IS NULL OR shipped_at >= received_at),
    CONSTRAINT pk_bronze_events PRIMARY KEY (received_at, id)
) PARTITION BY RANGE (received_at)
"""
BRONZE_EVIDENCE = f"""
CREATE TABLE bronze_evidence (
    {_item_columns("bronze_evidence")},
    ticket_id varchar(32) NOT NULL,
    held_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT ck_bronze_evidence_held_after_received CHECK (held_at >= received_at),
    CONSTRAINT fk_bronze_evidence_ticket_id_tickets FOREIGN KEY (ticket_id)
        REFERENCES tickets (id) ON DELETE CASCADE,
    CONSTRAINT pk_bronze_evidence PRIMARY KEY (id)
)
"""

CLEARED = (
    "classification_rank(classification) <= classification_rank("
    "coalesce(current_setting('vibesoar.max_classification', true), 'internal'))"
)
RAW_ID = f"nullif(current_setting('{RAW_SETTING}', true), '')::uuid"
OWNER_ON = f"coalesce(current_setting('{OWNER_SETTING}', true), '') = 'on'"
RAW_EVENTS = (
    f"id = {RAW_ID} AND {CLEARED} AND EXISTS (SELECT 1 FROM signals s "  # noqa: S608 SQL from this revision's constants, never input
    "JOIN tickets t ON t.id = s.ticket_id WHERE s.id = bronze_events.id)"
)
RAW_EVIDENCE = (
    f"id = {RAW_ID} AND {CLEARED} "  # noqa: S608 SQL from this revision's constants, never input
    "AND EXISTS (SELECT 1 FROM tickets t WHERE t.id = bronze_evidence.ticket_id)"
)
POLICIES = (
    (
        "bronze_events_system",
        "bronze_events",
        "ALL",
        "app_rw",
        "vibesoar_system_scope()",
        "vibesoar_system_scope()",
    ),
    ("bronze_events_raw", "bronze_events", "SELECT", "app_rw", RAW_EVENTS, None),
    ("bronze_events_owner", "bronze_events", "ALL", OWNER, OWNER_ON, OWNER_ON),
    (
        "bronze_evidence_system",
        "bronze_evidence",
        "ALL",
        "app_rw",
        "vibesoar_system_scope()",
        "vibesoar_system_scope()",
    ),
    ("bronze_evidence_raw", "bronze_evidence", "SELECT", "app_rw", RAW_EVIDENCE, None),
    ("bronze_evidence_owner", "bronze_evidence", "ALL", OWNER, OWNER_ON, OWNER_ON),
    ("signals_bronze_owner", "signals", "SELECT", OWNER, OWNER_ON, None),
)

ENSURE_PARTITIONS = """
CREATE FUNCTION bronze_ensure_partitions(p_from date, p_days integer)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_today date := (now() AT TIME ZONE 'UTC')::date;
    v_day date;
    v_name text;
    v_created integer := 0;
BEGIN
    IF p_from IS NULL OR p_days IS NULL OR p_days < 1 OR p_days > 31 THEN
        RAISE EXCEPTION 'days must be between 1 and 31' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_from < v_today - 90 OR p_from + p_days > v_today + 8 THEN
        RAISE EXCEPTION 'partitions from 90 days back to 8 days ahead only'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    FOR i IN 0 .. p_days - 1 LOOP
        v_day := p_from + i;
        v_name := 'bronze_events_p' || to_char(v_day, 'YYYYMMDD');
        CONTINUE WHEN to_regclass(v_name) IS NOT NULL;
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF bronze_events FOR VALUES FROM (%L) TO (%L)',
            v_name,
            (v_day::timestamp AT TIME ZONE 'UTC'),
            ((v_day + 1)::timestamp AT TIME ZONE 'UTC')
        );
        -- Only the parent's grants and policies ever apply (default privileges would give
        -- app_rw and readonly the partition itself).
        EXECUTE format('REVOKE ALL ON %I FROM PUBLIC, app_rw, readonly, audit_append', v_name);
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', v_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', v_name);
        v_created := v_created + 1;
    END LOOP;
    RETURN v_created;
END
$$
"""
ENSURE_SIGNATURE = "bronze_ensure_partitions(date, integer)"

BRONZE_STATS = f"""
CREATE FUNCTION bronze_stats(p_from timestamptz, p_to timestamptz)
RETURNS TABLE (
    source_id text, day date, items bigint, emitted bigint, ignored bigint, rejected bigint,
    duplicate bigint, bytes bigint, dropped_budget bigint
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    IF p_from IS NULL OR p_to IS NULL OR p_to <= p_from OR p_to - p_from > interval '92 days' THEN
        RAISE EXCEPTION 'range must be positive and at most 92 days'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- Opens the owner's SELECT policy for this query only; cleared before control returns,
    -- and an error rolls it back with the (sub)transaction.
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    RETURN QUERY
    SELECT b.source_id::text, (b.received_at AT TIME ZONE 'UTC')::date,
           count(*)::bigint,
           count(*) FILTER (WHERE b.outcome = 'emitted')::bigint,
           count(*) FILTER (WHERE b.outcome = 'ignored')::bigint,
           count(*) FILTER (WHERE b.outcome = 'rejected')::bigint,
           count(*) FILTER (WHERE b.outcome = 'duplicate')::bigint,
           coalesce(sum(b.payload_bytes), 0)::bigint,
           count(*) FILTER (WHERE b.payload_dropped IS NOT NULL)::bigint
    FROM bronze_events b
    WHERE b.received_at >= p_from AND b.received_at < p_to AND NOT b.testing
    GROUP BY 1, 2
    ORDER BY 1, 2;
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input
STATS_SIGNATURE = "bronze_stats(timestamptz, timestamptz)"

BRONZE_LINEAGE = f"""
CREATE FUNCTION bronze_lineage(p_ids uuid[])
RETURNS TABLE (
    id uuid, source_id text, connector_version integer, request_name text, event_kind text,
    received_at timestamptz, occurred_at timestamptz, outcome text, reason text, step text,
    flow_id text, flow_version integer, payload_sha256 text, payload_bytes integer,
    payload_dropped text, classification text, testing boolean, sealed boolean,
    held_at timestamptz
)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
#variable_conflict use_column
BEGIN
    IF p_ids IS NULL OR cardinality(p_ids) > {MAX_LINEAGE_IDS} THEN
        RAISE EXCEPTION 'at most {MAX_LINEAGE_IDS} ids' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    RETURN QUERY
    WITH wanted AS (SELECT DISTINCT u AS id FROM unnest(p_ids) AS u),
    rows AS (
        SELECT DISTINCT ON (b.id) b.id, b.source_id, b.connector_version, b.request_name,
               b.event_kind, b.received_at, b.occurred_at, b.outcome, b.reason, b.step,
               b.flow_id, b.flow_version, b.payload_sha256, b.payload_bytes,
               b.payload_dropped, b.classification, b.testing, NULL::timestamptz AS held_at
        FROM bronze_events b JOIN wanted w ON w.id = b.id
        ORDER BY b.id, b.received_at
    ),
    kept AS (
        SELECT e.id, e.source_id, e.connector_version, e.request_name, e.event_kind,
               e.received_at, e.occurred_at, e.outcome, e.reason, e.step, e.flow_id,
               e.flow_version, e.payload_sha256, e.payload_bytes, e.payload_dropped,
               e.classification, e.testing, e.held_at
        FROM bronze_evidence e JOIN wanted w ON w.id = e.id
    ),
    found AS (
        SELECT * FROM kept
        UNION ALL
        SELECT * FROM rows r WHERE NOT EXISTS (SELECT 1 FROM kept k WHERE k.id = r.id)
    )
    SELECT f.id, f.source_id::text, f.connector_version, f.request_name::text,
           f.event_kind::text, f.received_at, f.occurred_at, f.outcome::text, f.reason::text,
           f.step::text, f.flow_id::text, f.flow_version, f.payload_sha256::text,
           f.payload_bytes, f.payload_dropped::text, f.classification::text, f.testing,
           EXISTS (
               SELECT 1 FROM bronze_seals z
               WHERE z.source_id = f.source_id
                 AND z.hour = date_trunc('hour', f.received_at, 'UTC')
           ),
           f.held_at
    FROM found f
    WHERE f.step = 'builtin:detection'
       OR EXISTS (SELECT 1 FROM signals s WHERE s.id = f.id AND s.ticket_id IS NOT NULL)
    ORDER BY f.received_at, f.id;
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input
LINEAGE_SIGNATURE = "bronze_lineage(uuid[])"

ITEM_COLUMN_LIST = (
    "received_at, id, source_id, connector_version, request_name, transport_id, event_kind, "
    "occurred_at, entity_ids, payload, payload_bytes, payload_sha256, payload_dropped, "
    "classification, testing, outcome, reason, step, flow_id, flow_version"
)
ITEM_COLUMN_SELECT = ", ".join("b." + c.strip() for c in ITEM_COLUMN_LIST.split(","))
BRONZE_PURGE = f"""
CREATE FUNCTION bronze_purge(p_before timestamptz, p_testing_before timestamptz DEFAULT NULL)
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
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    -- Canary rows of the days that stay (the dropped days go with their partition).
    IF p_testing_before IS NOT NULL THEN
        RETURN QUERY
        WITH gone AS (
            DELETE FROM bronze_events b
            WHERE b.testing AND b.received_at < p_testing_before AND b.received_at >= p_before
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
        -- The evidence copy: rows of linked signals stay with their work item (LG7).
        INSERT INTO bronze_evidence ({ITEM_COLUMN_LIST}, ticket_id, held_at)
        SELECT {ITEM_COLUMN_SELECT},
               s.ticket_id, now()
        FROM bronze_events b
        JOIN signals s ON s.id = b.id AND s.ticket_id IS NOT NULL
        WHERE b.received_at >= v_from AND b.received_at < v_to AND NOT b.testing
        ON CONFLICT (id) DO NOTHING;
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
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input
PURGE_SIGNATURE = "bronze_purge(timestamptz, timestamptz)"

DEFINERS = (ENSURE_SIGNATURE, STATS_SIGNATURE, LINEAGE_SIGNATURE, PURGE_SIGNATURE)

FUNCTIONS = (
    (
        "bronze_events_guard",
        """
        CREATE FUNCTION bronze_events_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            v_expected record;  -- the partition's row type: the trigger runs per partition
        BEGIN
            v_expected := NEW;
            v_expected.shipped_at := OLD.shipped_at;
            IF v_expected IS DISTINCT FROM OLD THEN
                RAISE EXCEPTION 'a Bronze item never changes; only shipped_at is set'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF OLD.shipped_at IS NOT NULL AND NEW.shipped_at IS DISTINCT FROM OLD.shipped_at THEN
                RAISE EXCEPTION 'shipped_at is set once' USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
    (
        "bronze_events_no_delete",
        f"""
        CREATE FUNCTION bronze_events_no_delete() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            -- Only bronze_purge() deletes, and only canary rows; whole days go by
            -- detaching and dropping their partition.
            IF current_user = '{OWNER}' AND {OWNER_ON} AND OLD.testing THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'Bronze items are never deleted; partitions are dropped by '
                'bronze_purge()' USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """,
    ),
    (
        "bronze_reject_change",
        """
        CREATE FUNCTION bronze_reject_change() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only', TG_TABLE_NAME
                USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """,
    ),
    (
        "bronze_counters_guard",
        """
        CREATE FUNCTION bronze_counters_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.source_id IS DISTINCT FROM OLD.source_id OR NEW.hour IS DISTINCT FROM OLD.hour
               OR NEW.stored < OLD.stored OR NEW.bytes < OLD.bytes
               OR NEW.dropped_budget < OLD.dropped_budget OR NEW.shipped < OLD.shipped
               OR NEW.gaps < OLD.gaps THEN
                RAISE EXCEPTION 'Bronze counters never go down'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
    (
        "layer_backends_check",
        """
        CREATE FUNCTION layer_backends_check() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            v_report layer_conformance_reports;
        BEGIN
            IF NEW.kind <> 'activate' THEN
                RETURN NEW;
            END IF;
            SELECT * INTO v_report FROM layer_conformance_reports r
            WHERE r.id = NEW.conformance_report_id;
            IF NOT FOUND
               OR v_report.backend_id IS DISTINCT FROM NEW.backend_id
               OR v_report.adapter_version IS DISTINCT FROM NEW.adapter_version
               OR v_report.configuration_sha256 IS DISTINCT FROM NEW.configuration_sha256
               OR NOT v_report.passed OR NOT v_report.signature_verified
               OR v_report.environment <> 'deployment'
               OR v_report.uploaded_by IS DISTINCT FROM NEW.requested_by THEN
                RAISE EXCEPTION 'an activation needs a passing, signed deployment report of '
                    'exactly its backend, version and configuration, uploaded by the requester'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
    (
        "layer_shipments_guard",
        """
        CREATE FUNCTION layer_shipments_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            v_expected layer_shipments;
        BEGIN
            v_expected := NEW;
            v_expected.reconciled_at := OLD.reconciled_at;
            v_expected.reconciled_rows := OLD.reconciled_rows;
            IF v_expected IS DISTINCT FROM OLD
               OR (OLD.reconciled_at IS NOT NULL
                   AND (NEW.reconciled_at, NEW.reconciled_rows)
                       IS DISTINCT FROM (OLD.reconciled_at, OLD.reconciled_rows)) THEN
                RAISE EXCEPTION 'a shipment never changes; its reconciliation is written once'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
    (
        "reprocess_runs_guard",
        f"""
        CREATE FUNCTION reprocess_runs_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            v_expected reprocess_runs;
        BEGIN
            v_expected := NEW;
            v_expected.status := OLD.status;
            v_expected.decided_by := OLD.decided_by;
            v_expected.decided_at := OLD.decided_at;
            v_expected.decision_note := OLD.decision_note;
            v_expected.started_at := OLD.started_at;
            v_expected.ended_at := OLD.ended_at;
            v_expected.items_selected := OLD.items_selected;
            v_expected.signals_stored := OLD.signals_stored;
            v_expected.duplicates := OLD.duplicates;
            v_expected.rejected_again := OLD.rejected_again;
            v_expected.batches := OLD.batches;
            v_expected.error_summary := OLD.error_summary;
            IF v_expected IS DISTINCT FROM OLD THEN
                RAISE EXCEPTION 'a reprocess request never changes'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.status IS DISTINCT FROM OLD.status
               AND (OLD.status, NEW.status) NOT IN (VALUES {_transition_sql()}) THEN
                RAISE EXCEPTION 'reprocess status % cannot become %', OLD.status, NEW.status
                    USING ERRCODE = 'check_violation';
            END IF;
            IF OLD.decided_by IS NOT NULL
               AND (NEW.decided_by, NEW.decided_at)
                   IS DISTINCT FROM (OLD.decided_by, OLD.decided_at) THEN
                RAISE EXCEPTION 'a decision is recorded once' USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.items_selected < OLD.items_selected OR NEW.signals_stored < OLD.signals_stored
               OR NEW.duplicates < OLD.duplicates OR NEW.rejected_again < OLD.rejected_again
               OR NEW.batches < OLD.batches THEN
                RAISE EXCEPTION 'reprocess counts never go down'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
)

TRIGGERS = (
    ("bronze_events_guard", "BEFORE UPDATE", "bronze_events", "ROW", "bronze_events_guard"),
    ("bronze_events_no_delete", "BEFORE DELETE", "bronze_events", "ROW", "bronze_events_no_delete"),
    (
        "bronze_events_no_truncate",
        "BEFORE TRUNCATE",
        "bronze_events",
        "STATEMENT",
        "bronze_reject_change",
    ),
    ("bronze_evidence_guard", "BEFORE UPDATE", "bronze_evidence", "ROW", "bronze_reject_change"),
    (
        "bronze_seals_append_only",
        "BEFORE UPDATE OR DELETE",
        "bronze_seals",
        "ROW",
        "bronze_reject_change",
    ),
    (
        "bronze_seals_no_truncate",
        "BEFORE TRUNCATE",
        "bronze_seals",
        "STATEMENT",
        "bronze_reject_change",
    ),
    ("bronze_counters_guard", "BEFORE UPDATE", "bronze_counters", "ROW", "bronze_counters_guard"),
    (
        "layer_conformance_reports_append_only",
        "BEFORE UPDATE OR DELETE",
        "layer_conformance_reports",
        "ROW",
        "bronze_reject_change",
    ),
    (
        "layer_conformance_reports_no_truncate",
        "BEFORE TRUNCATE",
        "layer_conformance_reports",
        "STATEMENT",
        "bronze_reject_change",
    ),
    ("layer_backends_check", "BEFORE INSERT", "layer_backends", "ROW", "layer_backends_check"),
    (
        "layer_backends_append_only",
        "BEFORE UPDATE OR DELETE",
        "layer_backends",
        "ROW",
        "bronze_reject_change",
    ),
    (
        "layer_backends_no_truncate",
        "BEFORE TRUNCATE",
        "layer_backends",
        "STATEMENT",
        "bronze_reject_change",
    ),
    ("layer_shipments_guard", "BEFORE UPDATE", "layer_shipments", "ROW", "layer_shipments_guard"),
    ("reprocess_runs_guard", "BEFORE UPDATE", "reprocess_runs", "ROW", "reprocess_runs_guard"),
)


def _bronze() -> None:
    op.execute(BRONZE_EVENTS)
    op.create_index(
        "ix_bronze_events_source_received", "bronze_events", ["source_id", "received_at"]
    )
    op.create_index("ix_bronze_events_id", "bronze_events", ["id"])
    op.create_index(
        "ix_bronze_events_unshipped",
        "bronze_events",
        ["received_at"],
        postgresql_where=sa.text("shipped_at IS NULL"),
    )
    op.execute(BRONZE_EVIDENCE)
    op.create_index("ix_bronze_evidence_ticket_id", "bronze_evidence", ["ticket_id"])
    op.create_index(
        "ix_bronze_evidence_source_received", "bronze_evidence", ["source_id", "received_at"]
    )

    op.create_table(
        "bronze_seals",
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("hour", sa.DateTime(timezone=True), nullable=False),
        sa.Column("row_count", sa.BigInteger(), nullable=False),
        sa.Column("root_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "sealed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("audit_event_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            f"source_id ~ '{CONNECTOR_ID}'", name=op.f("ck_bronze_seals_source_id_format")
        ),
        sa.CheckConstraint("row_count >= 0", name=op.f("ck_bronze_seals_row_count_not_negative")),
        sa.CheckConstraint(
            f"root_sha256 ~ '{SHA256}'", name=op.f("ck_bronze_seals_root_sha256_hex")
        ),
        sa.CheckConstraint(
            "hour = date_trunc('hour', hour, 'UTC')", name=op.f("ck_bronze_seals_whole_hour")
        ),
        sa.CheckConstraint(
            "sealed_at >= hour + interval '1 hour'", name=op.f("ck_bronze_seals_after_the_hour")
        ),
        sa.PrimaryKeyConstraint("source_id", "hour", name=op.f("pk_bronze_seals")),
        sa.UniqueConstraint("audit_event_id", name=op.f("uq_bronze_seals_audit_event_id")),
    )
    op.create_table(
        "bronze_counters",
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("hour", sa.DateTime(timezone=True), nullable=False),
        *(
            sa.Column(c, sa.BigInteger(), server_default=sa.text("0"), nullable=False)
            for c in COUNTER_COLUMNS
        ),
        sa.CheckConstraint(
            " AND ".join(f"{c} >= 0" for c in COUNTER_COLUMNS),
            name=op.f("ck_bronze_counters_counts_not_negative"),
        ),
        sa.CheckConstraint(
            "dropped_budget <= stored AND shipped <= stored",
            name=op.f("ck_bronze_counters_counts_within_stored"),
        ),
        sa.CheckConstraint(
            "hour = date_trunc('hour', hour, 'UTC')", name=op.f("ck_bronze_counters_whole_hour")
        ),
        sa.PrimaryKeyConstraint("source_id", "hour", name=op.f("pk_bronze_counters")),
    )


def _backends() -> None:
    op.create_table(
        "layer_conformance_reports",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("backend_id", sa.String(length=64), nullable=False),
        sa.Column("adapter_version", sa.String(length=64), nullable=False),
        sa.Column("configuration_sha256", sa.String(length=64), nullable=False),
        sa.Column("environment", _enum("conformance_environment", *ENVIRONMENTS), nullable=False),
        sa.Column("cases", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column("ran_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("key_id", sa.String(length=128), nullable=False),
        sa.Column("signature", sa.String(length=2048), nullable=False),
        sa.Column("signature_verified", sa.Boolean(), nullable=False),
        sa.Column("uploaded_by", sa.String(length=64), nullable=False),
        sa.Column(
            "uploaded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            f"backend_id ~ '{CONNECTOR_ID}'",
            name=op.f("ck_layer_conformance_reports_backend_format"),
        ),
        sa.CheckConstraint(
            f"configuration_sha256 ~ '{SHA256}' AND report_sha256 ~ '{SHA256}'",
            name=op.f("ck_layer_conformance_reports_hashes_hex"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(cases) = 'array' AND jsonb_array_length(cases) = 10",
            name=op.f("ck_layer_conformance_reports_every_case"),
        ),
        sa.CheckConstraint(
            "passed = NOT jsonb_path_exists(cases, '$[*] ? (@.passed != true)')",
            name=op.f("ck_layer_conformance_reports_passed_when_all_passed"),
        ),
        sa.CheckConstraint(
            "uploaded_at >= ran_at", name=op.f("ck_layer_conformance_reports_uploaded_after_run")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_layer_conformance_reports")),
        sa.UniqueConstraint(
            "report_sha256", name=op.f("uq_layer_conformance_reports_report_sha256")
        ),
    )
    op.create_index(
        "ix_layer_conformance_reports_backend",
        "layer_conformance_reports",
        ["backend_id", "uploaded_at"],
    )
    op.create_table(
        "layer_backends",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("backend_id", sa.String(length=64), nullable=False),
        sa.Column(
            "kind", _enum("layer_backend_activation_kind", *ACTIVATION_KINDS), nullable=False
        ),
        sa.Column("adapter_version", sa.String(length=64), nullable=True),
        sa.Column("instance_id", sa.String(length=64), nullable=True),
        sa.Column("configuration_sha256", sa.String(length=64), nullable=True),
        sa.Column("conformance_report_id", sa.Uuid(), nullable=True),
        sa.Column("actor_id", sa.String(length=64), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=True),
        sa.Column("owner_approved_by", sa.String(length=64), nullable=True),
        sa.Column("owner_approval_id", sa.Uuid(), nullable=True),
        sa.Column("change_ticket_id", sa.String(length=32), nullable=True),
        sa.Column("reason", sa.String(length=2000), server_default="", nullable=False),
        sa.Column(
            "at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.CheckConstraint(
            f"backend_id ~ '{CONNECTOR_ID}' AND backend_id <> 'builtin'",
            name=op.f("ck_layer_backends_external_only"),
        ),
        sa.CheckConstraint(
            f"change_ticket_id ~ '{CHANGE_ITEM}'",
            name=op.f("ck_layer_backends_change_item_is_service_request"),
        ),
        sa.CheckConstraint(
            f"configuration_sha256 ~ '{SHA256}'", name=op.f("ck_layer_backends_configuration_hex")
        ),
        sa.CheckConstraint(
            "kind <> 'activate' OR (adapter_version IS NOT NULL AND instance_id IS NOT NULL "
            "AND configuration_sha256 IS NOT NULL AND conformance_report_id IS NOT NULL "
            "AND requested_by IS NOT NULL AND owner_approved_by IS NOT NULL "
            "AND owner_approval_id IS NOT NULL AND change_ticket_id IS NOT NULL)",
            name=op.f("ck_layer_backends_activation_has_evidence"),
        ),
        sa.CheckConstraint(
            "kind <> 'activate' OR (actor_id <> requested_by AND owner_approved_by <> actor_id "
            "AND owner_approved_by <> requested_by)",
            name=op.f("ck_layer_backends_four_eyes"),
        ),
        sa.CheckConstraint(
            "kind <> 'deactivate' OR length(reason) > 0",
            name=op.f("ck_layer_backends_deactivation_has_reason"),
        ),
        sa.ForeignKeyConstraint(
            ["conformance_report_id"],
            ["layer_conformance_reports.id"],
            name=op.f("fk_layer_backends_conformance_report_id_layer_conformance_reports"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_layer_backends")),
    )
    op.create_index("ix_layer_backends_backend_at", "layer_backends", ["backend_id", "at"])
    op.create_table(
        "layer_shipments",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("backend_id", sa.String(length=64), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("file_name", sa.String(length=300), nullable=False),
        sa.Column("first_id", sa.Uuid(), nullable=False),
        sa.Column("last_id", sa.Uuid(), nullable=False),
        sa.Column("rows", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "shipped_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reconciled_rows", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "backend_id <> 'builtin'", name=op.f("ck_layer_shipments_external_only")
        ),
        sa.CheckConstraint("rows >= 1", name=op.f("ck_layer_shipments_rows_positive")),
        sa.CheckConstraint(f"sha256 ~ '{SHA256}'", name=op.f("ck_layer_shipments_sha256_hex")),
        sa.CheckConstraint(
            "(reconciled_at IS NULL) = (reconciled_rows IS NULL) "
            "AND (reconciled_rows IS NULL OR reconciled_rows >= 0)",
            name=op.f("ck_layer_shipments_reconciled_together"),
        ),
        sa.CheckConstraint(
            "file_name ~ '^[0-9a-f-]{36}-[0-9a-f-]{36}-[0-9a-f]{64}\\.ndjson\\.gz$'",
            name=op.f("ck_layer_shipments_file_name_format"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_layer_shipments")),
        sa.UniqueConstraint(
            "backend_id",
            "source_id",
            "first_id",
            "last_id",
            "sha256",
            name=op.f("uq_layer_shipments_backend_id_source_id_first_id_last_id_sha256"),
        ),
    )
    op.create_table(
        "reprocess_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=False),
        sa.Column("flow_version", sa.Integer(), nullable=False),
        sa.Column("window_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_to", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason_code", _enum("reprocess_reason", *REPROCESS_REASONS), nullable=False),
        sa.Column("change_ticket_id", sa.String(length=32), nullable=False),
        sa.Column("note", sa.String(length=2000), server_default="", nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("status", _enum("reprocess_status", *REPROCESS_STATUSES), nullable=False),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.String(length=2000), server_default="", nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        *(
            sa.Column(c, sa.BigInteger(), server_default=sa.text("0"), nullable=False)
            for c in ("items_selected", "signals_stored", "duplicates", "rejected_again", "batches")
        ),
        sa.Column("error_summary", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "window_to > window_from AND window_to - window_from <= interval '90 days'",
            name=op.f("ck_reprocess_runs_window_within_retention"),
        ),
        sa.CheckConstraint(
            f"change_ticket_id ~ '{CHANGE_ITEM}'",
            name=op.f("ck_reprocess_runs_change_item_is_service_request"),
        ),
        sa.CheckConstraint("flow_version >= 1", name=op.f("ck_reprocess_runs_version_positive")),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by",
            name=op.f("ck_reprocess_runs_four_eyes"),
        ),
        sa.CheckConstraint(
            "(decided_by IS NULL) = (decided_at IS NULL) "
            "AND (status = 'requested') = (decided_by IS NULL)",
            name=op.f("ck_reprocess_runs_decided_when_decided"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('requested', 'rejected') OR (started_at IS NULL "
            "AND items_selected = 0)",
            name=op.f("ck_reprocess_runs_ran_only_when_approved"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('running', 'finished') OR started_at IS NOT NULL",
            name=op.f("ck_reprocess_runs_started_when_run"),
        ),
        sa.CheckConstraint(
            "(status = 'finished') <= (ended_at IS NOT NULL) "
            "AND (status <> 'running' OR ended_at IS NULL) "
            "AND (ended_at IS NULL OR started_at IS NULL OR ended_at >= started_at)",
            name=op.f("ck_reprocess_runs_ended_when_done"),
        ),
        sa.CheckConstraint(
            "items_selected >= 0 AND signals_stored >= 0 AND duplicates >= 0 "
            "AND rejected_again >= 0 AND batches >= 0 "
            "AND signals_stored + duplicates + rejected_again <= items_selected",
            name=op.f("ck_reprocess_runs_counts"),
        ),
        sa.CheckConstraint(
            "(status = 'failed') = (error_summary IS NOT NULL)",
            name=op.f("ck_reprocess_runs_error_when_failed"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reprocess_runs")),
    )
    op.create_index(
        "ix_reprocess_runs_flow_requested", "reprocess_runs", ["flow_id", "requested_at"]
    )


def _columns() -> None:
    op.add_column(
        "shadow_runs",
        sa.Column("recorded", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "shadow_runs", sa.Column("window_from", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("shadow_runs", sa.Column("window_to", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        op.f("ck_shadow_runs_recorded_window"),
        "shadow_runs",
        "(recorded = (window_from IS NOT NULL)) AND (recorded = (window_to IS NOT NULL)) "
        "AND (window_from IS NULL OR (window_to > window_from AND window_to <= started_at "
        "AND window_from >= started_at - interval '7 days'))",
    )
    op.add_column(
        "signal_flow_origins",
        sa.Column("reprocessed", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "decisions",
        sa.Column(
            "input_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_decisions_input_refs_ids"),
        "decisions",
        "jsonb_typeof(input_refs) = 'array' AND jsonb_array_length(input_refs) <= 64 "
        "AND NOT jsonb_path_exists(input_refs, '$[*] ? (@.type() != \"string\")')",
    )
    op.add_column("context_sections", sa.Column("connector_version", sa.Integer(), nullable=True))
    op.create_check_constraint(
        op.f("ck_context_sections_connector_version_positive"),
        "context_sections",
        "connector_version IS NULL OR connector_version >= 1",
    )
    op.drop_constraint(op.f("ck_approvals_approval_subject_type"), "approvals", type_="check")
    op.create_check_constraint(
        op.f("ck_approvals_approval_subject_type"),
        "approvals",
        f"subject_type IN ({_in(SUBJECT_TYPES)})",
    )


def upgrade() -> None:
    _bronze()
    _backends()
    _columns()
    for _name, function in FUNCTIONS:
        op.execute(function)
    for trigger, when, table, level, function in TRIGGERS:
        op.execute(
            f"CREATE TRIGGER {trigger} {when} ON {table} "
            f"FOR EACH {level} EXECUTE FUNCTION {function}()"
        )

    for name, table, command, role, using, check in POLICIES:
        with_check = f" WITH CHECK ({check})" if check is not None else ""
        op.execute(
            f"CREATE POLICY {name} ON {table} FOR {command} TO {role} USING ({using}){with_check}"
        )
    for table in ("bronze_events", "bronze_evidence"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON {table} FROM app_rw, readonly")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")
    op.execute("GRANT UPDATE (shipped_at) ON bronze_events TO app_rw")

    for table in TABLES:
        op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(COUNTER_COLUMNS)}) ON bronze_counters TO app_rw")
    op.execute("GRANT UPDATE (reconciled_at, reconciled_rows) ON layer_shipments TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(REPROCESS_COLUMNS)}) ON reprocess_runs TO app_rw")

    for function in (ENSURE_PARTITIONS, BRONZE_STATS, BRONZE_LINEAGE, BRONZE_PURGE):
        op.execute(function)
    for signature in DEFINERS:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {signature} TO app_rw")

    op.execute("SELECT bronze_ensure_partitions((now() AT TIME ZONE 'UTC')::date, 8)")


def downgrade() -> None:
    for signature in reversed(DEFINERS):
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    op.execute("DROP POLICY IF EXISTS signals_bronze_owner ON signals")
    op.execute("DELETE FROM approvals WHERE subject_type = 'layer_backend'")
    op.drop_constraint(op.f("ck_approvals_approval_subject_type"), "approvals", type_="check")
    op.create_check_constraint(
        op.f("ck_approvals_approval_subject_type"),
        "approvals",
        f"subject_type IN ({_in(SUBJECT_TYPES_0020)})",
    )
    op.drop_constraint(
        op.f("ck_context_sections_connector_version_positive"), "context_sections", type_="check"
    )
    op.drop_column("context_sections", "connector_version")
    op.drop_constraint(op.f("ck_decisions_input_refs_ids"), "decisions", type_="check")
    op.drop_column("decisions", "input_refs")
    op.drop_column("signal_flow_origins", "reprocessed")
    op.drop_constraint(op.f("ck_shadow_runs_recorded_window"), "shadow_runs", type_="check")
    for column in ("window_to", "window_from", "recorded"):
        op.drop_column("shadow_runs", column)
    for table in reversed(TABLES):
        op.drop_table(table)
    op.execute("DROP TABLE bronze_evidence")
    op.execute("DROP TABLE bronze_events")
    for name, _function in reversed(FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {name}()")
