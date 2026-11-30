"""NB-002: capabilities as data products, built by notebooks (ADR 0021, ND3 to ND13).

Bronze sealed by the broker (ND3, forced row level security as in 0021)
    ``bronze_events`` and ``bronze_evidence`` gain the broker's steps ``intake``,
    ``request`` and ``shadow``. A broker row carries **no outcome** (``outcome`` is
    nullable, and ``(step IN broker steps) = (outcome IS NULL)``), names its declared
    request, and may be a metadata-only seal: no payload without a drop reason (Bronze
    recording off, ND3) or a transport reject (``transport_schema``, ``too_deep``,
    ``oversize``) with its hash, size and reason and never its payload. Rows of the legacy
    path keep every rule of 0021: an outcome, a reason exactly when rejected, never a
    transport reject. The content stays insert-only (0021's guard), so nobody sets an
    outcome on a broker row afterwards.
    ``bronze_outcomes``: the outcome the intake decides later for an ``intake`` item, one
    per item, insert-only for everyone (only ``bronze_purge()`` deletes, as the owner,
    the outcomes of the days it drops, and keeps those of items kept as evidence). An
    outcome names a visible ``intake`` row of ``bronze_events`` with the same
    ``(received_at, id)`` and no outcome (trigger); its decider is ``flow``, ``builtin``
    or ``builtin:detection``, never a broker step. Forced row level security like
    ``bronze_events``: system scope, the raw view of exactly the item a person may open,
    the owner inside its functions.
    ``bronze_stats``, ``bronze_lineage`` and ``bronze_purge`` read the outcome of a broker
    row from ``bronze_outcomes``; ``bronze_stats`` leaves shadow rows out (a candidate's
    copy of PROD's items). Their signatures, grants and the 0024 lock timeout stay.

Kernels (ND6; ids, hashes and times, no RLS for the leases)
    ``kernel_leases``: one row per long-lived kernel (``intake:<source>``,
    ``requests:<source>``, ``gold:<capability>``) with its holder and heartbeat. A holder
    takes over a lease only after the heartbeat is 15 s old; a heartbeat never goes back.
    ``kernel_calls``: one call from another process to a kernel: operation, params and
    their hash, classification, deadline (at most 10 minutes), then **one** status update
    from ``pending``: ``answered`` or ``failed`` by the lease's holder (the heartbeat
    within 15 s), never after the deadline; ``expired`` by anyone once the deadline
    passed. A final call never changes again, and only a final call is deleted (the
    queue's retention). ``NOTIFY knots_kernel_calls, '<kernel id>'`` on insert and
    ``NOTIFY knots_kernel_answers, '<call id>'`` on the status update: ids only.
    Forced row level security: system scope for the kernel host; a person's transaction
    submits a call within its clearance and reads back only the call it names in
    ``vibesoar.kernel_call``.

Silver and Gold records (ND10, ND11; forced RLS by classification as ``signals``)
    ``silver_records`` and ``gold_records``: one row per dataset and record key with the
    record, its SHA-256, its classification and need-to-know topic, a version and the
    notebook version that wrote it. Written in system scope only (the stores, NB-013),
    upserted by key: the version moves up by one, the classification never goes down, a
    need-to-know topic never goes away, the dataset and key never change, nothing is
    deleted by ``app_rw``. A person reads a record within ``vibesoar.max_classification``
    and, for a record with a topic, only with that topic in ``vibesoar.need_to_know``
    (a comma list, set by the reader like ``vibesoar.ticket_grants``).

The capability switch (ND11; platform metadata, no RLS, append-only even for the owner)
    ``gold_equivalence_runs``: one row per **finished** run (``passed`` or ``failed``;
    the running state lives in the job queue), with its consumers and counts only.
    ``capability_switches``: every switch; a switch to ``gold`` names a passing run of
    exactly its capability and Gold version, finished within 24 hours, that another
    person requested (trigger). ``orchestration`` has no Gold and never switches.

Flows (ND13)
    ``flows`` gains ``capability_id``, ``notebook_kind`` (a flow kind: ``silver``,
    ``gold``, ``decide``, ``enrich``), ``notebook_stem`` (matching the kind's prefix; one
    flow per notebook) and ``moved_from_path``; a moved flow's ``repository_path`` becomes
    ``capabilities/<capability>/<stem>.ipynb`` (the column widens to 160). Decide
    notebooks are exactly the decision flows. ``flow_versions`` gains ``requests_sha256``
    and ``manifest_sha256``.

People and versions are referenced by value, without foreign keys, as in 0019 to 0021.

Value sets are frozen as at this revision: a migration never imports live enums.

``add_column`` emits no CHECK for a non-native enum: the value sets are named here.

Sealed items are evidence: the downgrade refuses rather than drop them. The tables take
their policies, triggers, indexes and grants with them.

Revision ID: 0027
Revises: 0026 (comment attachments)
"""

import importlib.util
from collections.abc import Sequence
from pathlib import Path

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OWNER = "vibesoar_owner"
OWNER_SETTING = "vibesoar.bronze_owner"
RAW_SETTING = "vibesoar.bronze_raw"
CALL_SETTING = "vibesoar.kernel_call"
NEED_TO_KNOW_SETTING = "vibesoar.need_to_know"
CALLS_CHANNEL = "knots_kernel_calls"
ANSWERS_CHANNEL = "knots_kernel_answers"

OUTCOMES = ("emitted", "ignored", "rejected", "duplicate")
DECIDERS = ("flow", "builtin", "builtin:detection")
"""The steps of 0021: who decides an outcome."""
BROKER = ("intake", "request", "shadow")
"""``vibesoar_contracts.layers.BROKER_STEPS``: the rows the broker seals (ND3)."""
STEPS = (*DECIDERS, *BROKER)
TRANSPORT_REJECTS = ("transport_schema", "too_deep", "oversize")
CLASSIFICATIONS = ("internal", "confidential", "cid")
CAPABILITIES = (
    "detection",
    "orchestration",
    "firewall_policy",
    "identity",
    "ueba",
    "sandbox",
    "ticketing",
)
NOTEBOOK_KINDS = ("bronze_intake", "bronze_requests", "silver", "gold", "decide", "act", "enrich")
FLOW_KINDS = ("silver", "gold", "decide", "enrich")
"""The kinds a ``flows`` row continues (ND13); Bronze and Act continue connector versions."""
SWITCH_MODES = ("legacy", "gold")
EQUIVALENCE_STATUSES = ("running", "passed", "failed")
CALL_STATUSES = ("pending", "answered", "failed", "expired")

SHA256 = "^[0-9a-f]{64}$"
REASON = "^[a-z][a-z0-9_]{1,39}$"
STEM = "[a-z][a-z0-9]*(-[a-z0-9]+)*"
CAPS = "|".join(CAPABILITIES)
KERNEL_ID = "^(intake|requests|gold):[a-z][a-z0-9_/-]{1,130}$"
PROCESS = "^[a-z0-9][a-z0-9_.:-]{0,127}$"
OPERATION = "^[a-z][a-z0-9_.:-]{0,63}$"
DATASET = "^[a-z][a-z0-9_]{1,63}$"
TOPIC = "^[a-z][a-z0-9_]{0,31}$"
NOTEBOOK_ID = f"^({CAPS})/{STEM}$"
FLOW_PATH = "^flows/[a-z0-9][a-z0-9_-]{0,63}/$"
MOVED_FROM = "^(flows|connectors)/[a-z0-9][a-z0-9_-]{0,63}/([a-z0-9_.-]+(/[a-z0-9_.-]+)*)?$"
JUSTIFICATION = (
    "char_length(justification) BETWEEN 20 AND 2000 "
    "AND justification = btrim(justification) "
    "AND justification !~ '[\\x01-\\x1f\\x7f-\\x9f]'"
)
"""As ``vibesoar_db.models.JUSTIFICATION_SQL`` (0022)."""
LEASE_TTL = "15 seconds"
MAX_CALL_WAIT = "10 minutes"
MAX_PARAMS_BYTES = 16 * 1024
MAX_ANSWER_BYTES = 1024 * 1024
MAX_RECORD_BYTES = 64 * 1024
MAX_REFS = 64
SWITCH_EQUIVALENCE = "24 hours"

ITEM_TABLES = ("bronze_events", "bronze_evidence")
RECORD_TABLES = ("silver_records", "gold_records")
APPEND_ONLY = ("gold_equivalence_runs", "capability_switches")

CLEARED = (
    "classification_rank(classification) <= classification_rank("
    "coalesce(current_setting('vibesoar.max_classification', true), 'internal'))"
)
SYSTEM = "vibesoar_system_scope()"
OWNER_ON = f"coalesce(current_setting('{OWNER_SETTING}', true), '') = 'on'"
RAW_ID = f"nullif(current_setting('{RAW_SETTING}', true), '')::uuid"
CALL_ID = f"nullif(current_setting('{CALL_SETTING}', true), '')::uuid"
KNOWN_TOPIC = (
    "(need_to_know IS NULL OR need_to_know = ANY (string_to_array("
    f"coalesce(current_setting('{NEED_TO_KNOW_SETTING}', true), ''), ',')))"
)


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum(name: str, values: Sequence[str]) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def _array(column: str, limit: int) -> str:
    return (
        f"jsonb_typeof({column}) = 'array' AND jsonb_array_length({column}) <= {limit} "
        f"AND NOT jsonb_path_exists({column}, '$[*] ? (@.type() != \"string\")')"
    )


BROKER_SQL = f"step IN ({_in(BROKER)})"
ITEM_CHECKS_0021 = {
    "bronze_step": f"step IN ({_in(DECIDERS)})",
    "reason_when_rejected": "(outcome = 'rejected') = (reason IS NOT NULL)",
    "no_transport_rejects": f"reason IS NULL OR reason NOT IN ({_in(TRANSPORT_REJECTS)})",
    "dropped_has_no_payload": "(payload IS NULL) = (payload_dropped IS NOT NULL)",
}
"""The CHECKs of 0021 this revision replaces, as they were (for the downgrade)."""
ITEM_CHECKS = {
    "bronze_step": f"step IN ({_in(STEPS)})",
    "reason_when_rejected": (
        f"CASE WHEN {BROKER_SQL} "
        f"THEN reason IS NULL OR reason IN ({_in(TRANSPORT_REJECTS)}) "
        "ELSE (outcome = 'rejected') = (reason IS NOT NULL) END"
    ),
    "no_transport_rejects": (
        f"reason IS NULL OR reason NOT IN ({_in(TRANSPORT_REJECTS)}) "
        f"OR ({BROKER_SQL} AND payload IS NULL AND payload_dropped IS NULL)"
    ),
    "dropped_has_no_payload": (
        f"CASE WHEN {BROKER_SQL} THEN payload IS NULL OR payload_dropped IS NULL "
        "ELSE (payload IS NULL) = (payload_dropped IS NOT NULL) END"
    ),
}
NEW_ITEM_CHECKS = {
    "broker_row_has_no_outcome": f"({BROKER_SQL}) = (outcome IS NULL)",
    "broker_row_names_its_request": f"NOT ({BROKER_SQL}) OR request_name IS NOT NULL",
}

OUTCOME_POLICIES = (
    ("bronze_outcomes_system", "ALL", "app_rw", SYSTEM, SYSTEM),
    (
        "bronze_outcomes_raw",
        "SELECT",
        "app_rw",
        f"item_id = {RAW_ID} AND (EXISTS (SELECT 1 FROM bronze_events b "  # noqa: S608 SQL from this revision's constants, never input
        "WHERE b.id = bronze_outcomes.item_id AND b.received_at = bronze_outcomes.received_at) "
        "OR EXISTS (SELECT 1 FROM bronze_evidence e WHERE e.id = bronze_outcomes.item_id))",
        None,
    ),
    ("bronze_outcomes_owner", "ALL", OWNER, OWNER_ON, OWNER_ON),
)
"""The raw view of an outcome is the raw view of its item: the subqueries run under the
item tables' own policies (0021), so the predicates are theirs, never a copy."""

STATS_SIGNATURE = "bronze_stats(timestamptz, timestamptz)"
LINEAGE_SIGNATURE = "bronze_lineage(uuid[])"
PURGE_SIGNATURE = "bronze_purge(timestamptz, timestamptz)"
PURGE_LOCK_TIMEOUT = "2s"
"""0024: the purge takes ``ACCESS EXCLUSIVE`` on ``bronze_events`` and gives up after 2 s."""

BRONZE_STATS = f"""
CREATE OR REPLACE FUNCTION bronze_stats(p_from timestamptz, p_to timestamptz)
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
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    -- A broker row's outcome is in bronze_outcomes (ND3); shadow rows are a candidate's
    -- copy of PROD's items and count nowhere.
    RETURN QUERY
    SELECT b.source_id::text, (b.received_at AT TIME ZONE 'UTC')::date,
           count(*)::bigint,
           count(*) FILTER (WHERE coalesce(b.outcome, o.outcome) = 'emitted')::bigint,
           count(*) FILTER (WHERE coalesce(b.outcome, o.outcome) = 'ignored')::bigint,
           count(*) FILTER (WHERE coalesce(b.outcome, o.outcome) = 'rejected')::bigint,
           count(*) FILTER (WHERE coalesce(b.outcome, o.outcome) = 'duplicate')::bigint,
           coalesce(sum(b.payload_bytes), 0)::bigint,
           count(*) FILTER (WHERE b.payload_dropped IS NOT NULL)::bigint
    FROM bronze_events b
    LEFT JOIN bronze_outcomes o ON o.received_at = b.received_at AND o.item_id = b.id
    WHERE b.received_at >= p_from AND b.received_at < p_to AND NOT b.testing
      AND b.step <> 'shadow'
    GROUP BY 1, 2
    ORDER BY 1, 2;
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input

DECIDED = """
           coalesce({t}.outcome, o.outcome) AS outcome,
           coalesce({t}.reason, o.reason) AS reason,
           CASE WHEN o.item_id IS NULL THEN {t}.step ELSE o.step END AS step,
           coalesce({t}.flow_id, o.flow_id) AS flow_id,
           coalesce({t}.flow_version, o.flow_version) AS flow_version,"""
BRONZE_LINEAGE = f"""
CREATE OR REPLACE FUNCTION bronze_lineage(p_ids uuid[])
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
    IF p_ids IS NULL OR cardinality(p_ids) > 500 THEN
        RAISE EXCEPTION 'at most 500 ids' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    RETURN QUERY
    WITH wanted AS (SELECT DISTINCT u AS id FROM unnest(p_ids) AS u),
    rows AS (
        SELECT DISTINCT ON (b.id) b.id, b.source_id, b.connector_version, b.request_name,
               b.event_kind, b.received_at, b.occurred_at,{DECIDED.format(t="b")}
               b.payload_sha256, b.payload_bytes,
               b.payload_dropped, b.classification, b.testing, NULL::timestamptz AS held_at
        FROM bronze_events b JOIN wanted w ON w.id = b.id
        LEFT JOIN bronze_outcomes o ON o.received_at = b.received_at AND o.item_id = b.id
        ORDER BY b.id, b.received_at
    ),
    kept AS (
        SELECT e.id, e.source_id, e.connector_version, e.request_name, e.event_kind,
               e.received_at, e.occurred_at,{DECIDED.format(t="e")}
               e.payload_sha256, e.payload_bytes, e.payload_dropped,
               e.classification, e.testing, e.held_at
        FROM bronze_evidence e JOIN wanted w ON w.id = e.id
        LEFT JOIN bronze_outcomes o ON o.received_at = e.received_at AND o.item_id = e.id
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

ITEM_COLUMN_LIST = (
    "received_at, id, source_id, connector_version, request_name, transport_id, event_kind, "
    "occurred_at, entity_ids, payload, payload_bytes, payload_sha256, payload_dropped, "
    "classification, testing, outcome, reason, step, flow_id, flow_version"
)
ITEM_COLUMN_SELECT = ", ".join("b." + c.strip() for c in ITEM_COLUMN_LIST.split(","))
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
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    -- Canary rows of the days that stay (the dropped days go with their partition), with
    -- their outcomes.
    IF p_testing_before IS NOT NULL THEN
        DELETE FROM bronze_outcomes o USING bronze_events b
        WHERE b.id = o.item_id AND b.received_at = o.received_at AND b.testing
          AND b.received_at < p_testing_before AND b.received_at >= p_before;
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
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input


RECORD_COLUMNS = (
    "record",
    "record_sha256",
    "classification",
    "need_to_know",
    "version",
    "notebook_id",
    "notebook_version",
    "observed_at",
    "written_at",
)
"""The only columns of a record that ``app_rw`` may update (the upsert by key)."""


CALL_COLUMNS = ("status", "answered_by", "answered_at", "answer", "answer_refs", "error_code")
"""The only columns of ``kernel_calls`` that ``app_rw`` may update (the one status update)."""
LEASE_COLUMNS = ("holder", "acquired_at", "heartbeat_at")

FUNCTIONS = (
    (
        "bronze_outcomes_check",
        """
        CREATE FUNCTION bronze_outcomes_check() RETURNS trigger
        LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
        BEGIN
            -- Once per statement over its new rows (the intake writes a batch's outcomes
            -- in one statement; a row trigger costs about 60 us per outcome, NB-012).
            -- Under the caller's row level security: the intake writes in system scope.
            IF EXISTS (
                SELECT 1 FROM fresh n
                WHERE NOT EXISTS (
                    SELECT 1 FROM bronze_events b
                    WHERE b.received_at = n.received_at AND b.id = n.item_id
                      AND b.step = 'intake' AND b.outcome IS NULL
                )
            ) THEN
                RAISE EXCEPTION 'an outcome names a sealed intake item without one'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF EXISTS (SELECT 1 FROM fresh n WHERE n.decided_at IS DISTINCT FROM now()) THEN
                RAISE EXCEPTION 'an outcome is dated when it is written'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NULL;
        END
        $$
        """,
    ),
    (
        "bronze_outcomes_no_delete",
        f"""
        CREATE FUNCTION bronze_outcomes_no_delete() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            -- Only bronze_purge() deletes, as the owner, the outcomes of the days it drops.
            IF current_user = '{OWNER}' AND {OWNER_ON} THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'Bronze outcomes are never deleted but by bronze_purge()'
                USING ERRCODE = 'insufficient_privilege';
        END
        $$
        """,
    ),
    (
        "kernel_leases_guard",
        f"""
        CREATE FUNCTION kernel_leases_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.kernel_id IS DISTINCT FROM OLD.kernel_id THEN
                RAISE EXCEPTION 'a lease is for one kernel' USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.holder IS DISTINCT FROM OLD.holder THEN
                IF OLD.heartbeat_at > now() - interval '{LEASE_TTL}' THEN
                    RAISE EXCEPTION 'the lease is held' USING ERRCODE = 'lock_not_available';
                END IF;
                IF NEW.acquired_at IS DISTINCT FROM now() OR NEW.heartbeat_at IS DISTINCT FROM now()
                THEN
                    RAISE EXCEPTION 'a lease is taken over now'
                        USING ERRCODE = 'check_violation';
                END IF;
            ELSIF NEW.acquired_at IS DISTINCT FROM OLD.acquired_at
                  OR NEW.heartbeat_at < OLD.heartbeat_at THEN
                RAISE EXCEPTION 'a heartbeat only moves forward' USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
    (
        "kernel_calls_guard",
        f"""
        CREATE FUNCTION kernel_calls_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
        BEGIN
            IF (NEW.id, NEW.kernel_id, NEW.operation, NEW.params, NEW.params_sha256,
                NEW.classification, NEW.submitted_by, NEW.submitted_at, NEW.deadline_at)
               IS DISTINCT FROM
               (OLD.id, OLD.kernel_id, OLD.operation, OLD.params, OLD.params_sha256,
                OLD.classification, OLD.submitted_by, OLD.submitted_at, OLD.deadline_at) THEN
                RAISE EXCEPTION 'a kernel call never changes; only its status is set once'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF OLD.status <> 'pending' OR NEW.status = 'pending' THEN
                RAISE EXCEPTION 'a kernel call gets one status update, from pending'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.answered_at IS DISTINCT FROM now() THEN
                RAISE EXCEPTION 'a status is dated when it is written'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.status = 'expired' THEN
                IF now() <= OLD.deadline_at THEN
                    RAISE EXCEPTION 'a call expires after its deadline'
                        USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END IF;
            IF NEW.status = 'answered' AND now() > OLD.deadline_at THEN
                RAISE EXCEPTION 'a call is never answered late' USING ERRCODE = 'check_violation';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM kernel_leases l
                WHERE l.kernel_id = NEW.kernel_id AND l.holder = NEW.answered_by
                  AND l.heartbeat_at > now() - interval '{LEASE_TTL}'
            ) THEN
                RAISE EXCEPTION 'only the holder of the kernel''s lease answers'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
        END
        $$
        """,  # noqa: S608 SQL from this revision's constants, never input
    ),
    (
        "kernel_calls_no_delete",
        """
        CREATE FUNCTION kernel_calls_no_delete() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF OLD.status = 'pending' THEN
                RAISE EXCEPTION 'a pending call is answered or expires, never deleted'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN OLD;
        END
        $$
        """,
    ),
    (
        "kernel_calls_notify",
        f"""
        CREATE FUNCTION kernel_calls_notify() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            -- Ids only: the payload of a notification is visible to every listener.
            IF TG_OP = 'INSERT' THEN
                PERFORM pg_notify('{CALLS_CHANNEL}', NEW.kernel_id);
            ELSE
                PERFORM pg_notify('{ANSWERS_CHANNEL}', NEW.id::text);
            END IF;
            RETURN NULL;
        END
        $$
        """,
    ),
    (
        "records_guard",
        """
        CREATE FUNCTION records_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF to_jsonb(NEW) - 'record' - 'record_sha256' - 'classification' - 'need_to_know'
                   - 'version' - 'notebook_id' - 'notebook_version' - 'observed_at'
                   - 'written_at'
               IS DISTINCT FROM
               to_jsonb(OLD) - 'record' - 'record_sha256' - 'classification' - 'need_to_know'
                   - 'version' - 'notebook_id' - 'notebook_version' - 'observed_at'
                   - 'written_at' THEN
                RAISE EXCEPTION 'a record keeps its dataset and key'
                    USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'an upsert writes the next version'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF classification_rank(NEW.classification) < classification_rank(OLD.classification)
               OR (OLD.need_to_know IS NOT NULL
                   AND NEW.need_to_know IS DISTINCT FROM OLD.need_to_know) THEN
                RAISE EXCEPTION 'a record''s classification is never lowered'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF NEW.written_at < OLD.written_at THEN
                RAISE EXCEPTION 'a record is rewritten later, never earlier'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """,
    ),
    (
        "capability_switches_check",
        f"""
        CREATE FUNCTION capability_switches_check() RETURNS trigger
        LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
        BEGIN
            -- A switch without its evidence is refused by the CHECK instead.
            IF NEW.mode <> 'gold' OR NEW.equivalence_run_id IS NULL OR NEW.gold_version IS NULL
            THEN
                RETURN NEW;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM gold_equivalence_runs r
                WHERE r.id = NEW.equivalence_run_id AND r.capability = NEW.capability
                  AND r.gold_version = NEW.gold_version AND r.status = 'passed'
                  AND r.ended_at >= now() - interval '{SWITCH_EQUIVALENCE}'
                  AND r.requested_by <> NEW.switched_by
            ) THEN
                RAISE EXCEPTION 'a switch to gold names a passing equivalence run of its Gold '
                    'version, finished within 24 hours and requested by another person'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$
        """,  # noqa: S608 SQL from this revision's constants, never input
    ),
)
"""``bronze_reject_change()`` (0021) refuses the changes of the append-only tables."""

OUTCOMES_CHECK_TRIGGER = (
    "CREATE TRIGGER bronze_outcomes_check AFTER INSERT ON bronze_outcomes "
    "REFERENCING NEW TABLE AS fresh FOR EACH STATEMENT EXECUTE FUNCTION bronze_outcomes_check()"
)
"""Once per statement, over the statement's new rows (a transition table)."""

TRIGGERS = (
    (
        "bronze_outcomes_append_only",
        "BEFORE UPDATE",
        "bronze_outcomes",
        "ROW",
        "bronze_reject_change",
    ),
    (
        "bronze_outcomes_no_delete",
        "BEFORE DELETE",
        "bronze_outcomes",
        "ROW",
        "bronze_outcomes_no_delete",
    ),
    (
        "bronze_outcomes_no_truncate",
        "BEFORE TRUNCATE",
        "bronze_outcomes",
        "STATEMENT",
        "bronze_reject_change",
    ),
    ("kernel_leases_guard", "BEFORE UPDATE", "kernel_leases", "ROW", "kernel_leases_guard"),
    ("kernel_calls_guard", "BEFORE UPDATE", "kernel_calls", "ROW", "kernel_calls_guard"),
    ("kernel_calls_no_delete", "BEFORE DELETE", "kernel_calls", "ROW", "kernel_calls_no_delete"),
    ("kernel_calls_notify", "AFTER INSERT OR UPDATE", "kernel_calls", "ROW", "kernel_calls_notify"),
    ("silver_records_guard", "BEFORE UPDATE", "silver_records", "ROW", "records_guard"),
    ("gold_records_guard", "BEFORE UPDATE", "gold_records", "ROW", "records_guard"),
    *(
        trigger
        for table in APPEND_ONLY
        for trigger in (
            (
                f"{table}_append_only",
                "BEFORE UPDATE OR DELETE",
                table,
                "ROW",
                "bronze_reject_change",
            ),
            (f"{table}_no_truncate", "BEFORE TRUNCATE", table, "STATEMENT", "bronze_reject_change"),
        )
    ),
    (
        "capability_switches_check",
        "BEFORE INSERT",
        "capability_switches",
        "ROW",
        "capability_switches_check",
    ),
)


def _items() -> None:
    for table in ITEM_TABLES:
        op.alter_column(table, "outcome", existing_type=sa.String(length=40), nullable=True)
        for name, check in ITEM_CHECKS.items():
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table, type_="check")
            op.create_check_constraint(op.f(f"ck_{table}_{name}"), table, check)
        for name, check in NEW_ITEM_CHECKS.items():
            op.create_check_constraint(op.f(f"ck_{table}_{name}"), table, check)


def _outcomes() -> None:
    op.create_table(
        "bronze_outcomes",
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("item_id", sa.Uuid(), nullable=False),
        sa.Column("outcome", _enum("bronze_outcome", OUTCOMES), nullable=False),
        sa.Column("reason", sa.String(length=40), nullable=True),
        sa.Column("step", _enum("bronze_step", STEPS), nullable=False),
        sa.Column("flow_id", sa.String(length=64), nullable=True),
        sa.Column("flow_version", sa.Integer(), nullable=True),
        sa.Column(
            "decided_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            f"step IN ({_in(DECIDERS)})", name=op.f("ck_bronze_outcomes_decided_by_a_decider")
        ),
        sa.CheckConstraint(
            "(outcome = 'rejected') = (reason IS NOT NULL)",
            name=op.f("ck_bronze_outcomes_reason_when_rejected"),
        ),
        sa.CheckConstraint(f"reason ~ '{REASON}'", name=op.f("ck_bronze_outcomes_reason_format")),
        sa.CheckConstraint(
            f"reason IS NULL OR reason NOT IN ({_in(TRANSPORT_REJECTS)})",
            name=op.f("ck_bronze_outcomes_no_transport_rejects"),
        ),
        sa.CheckConstraint(
            "(step = 'flow') = (flow_id IS NOT NULL) "
            "AND (flow_id IS NULL) = (flow_version IS NULL) "
            "AND (flow_version IS NULL OR flow_version >= 1)",
            name=op.f("ck_bronze_outcomes_flow_step_names_the_flow"),
        ),
        sa.CheckConstraint(
            "decided_at >= received_at", name=op.f("ck_bronze_outcomes_decided_after_received")
        ),
        sa.PrimaryKeyConstraint("received_at", "item_id", name=op.f("pk_bronze_outcomes")),
    )
    op.create_index("ix_bronze_outcomes_item_id", "bronze_outcomes", ["item_id"])
    for name, command, role, using, check in OUTCOME_POLICIES:
        with_check = f" WITH CHECK ({check})" if check is not None else ""
        op.execute(
            f"CREATE POLICY {name} ON bronze_outcomes FOR {command} TO {role} "
            f"USING ({using}){with_check}"
        )
    op.execute("ALTER TABLE bronze_outcomes ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE bronze_outcomes FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON bronze_outcomes FROM app_rw, readonly")
    op.execute("GRANT SELECT, INSERT ON bronze_outcomes TO app_rw")


def _kernels() -> None:
    op.create_table(
        "kernel_leases",
        sa.Column("kernel_id", sa.String(length=140), nullable=False),
        sa.Column("holder", sa.String(length=128), nullable=False),
        sa.Column(
            "acquired_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "heartbeat_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            f"kernel_id ~ '{KERNEL_ID}'", name=op.f("ck_kernel_leases_kernel_id_format")
        ),
        sa.CheckConstraint(f"holder ~ '{PROCESS}'", name=op.f("ck_kernel_leases_holder_format")),
        sa.CheckConstraint(
            "heartbeat_at >= acquired_at", name=op.f("ck_kernel_leases_heartbeat_after_acquired")
        ),
        sa.PrimaryKeyConstraint("kernel_id", name=op.f("pk_kernel_leases")),
    )
    op.create_table(
        "kernel_calls",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("kernel_id", sa.String(length=140), nullable=False),
        sa.Column("operation", sa.String(length=64), nullable=False),
        sa.Column(
            "params",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("params_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "classification",
            _enum("classification", CLASSIFICATIONS),
            server_default="internal",
            nullable=False,
        ),
        sa.Column("submitted_by", sa.String(length=128), nullable=False),
        sa.Column(
            "submitted_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "status",
            _enum("kernel_call_status", CALL_STATUSES),
            server_default="pending",
            nullable=False,
        ),
        sa.Column("answered_by", sa.String(length=128), nullable=True),
        sa.Column("answered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("answer", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "answer_refs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("error_code", sa.String(length=40), nullable=True),
        sa.CheckConstraint(
            f"kernel_id ~ '{KERNEL_ID}'", name=op.f("ck_kernel_calls_kernel_id_format")
        ),
        sa.CheckConstraint(
            f"operation ~ '{OPERATION}'", name=op.f("ck_kernel_calls_operation_format")
        ),
        sa.CheckConstraint(
            f"submitted_by ~ '{PROCESS}' AND (answered_by IS NULL OR answered_by ~ '{PROCESS}')",
            name=op.f("ck_kernel_calls_process_format"),
        ),
        sa.CheckConstraint(
            f"jsonb_typeof(params) = 'object' AND octet_length(params::text) <= {MAX_PARAMS_BYTES}",
            name=op.f("ck_kernel_calls_params_bounded"),
        ),
        sa.CheckConstraint(
            f"params_sha256 ~ '{SHA256}'", name=op.f("ck_kernel_calls_params_sha256_hex")
        ),
        sa.CheckConstraint(
            "deadline_at > submitted_at "
            f"AND deadline_at <= submitted_at + interval '{MAX_CALL_WAIT}'",
            name=op.f("ck_kernel_calls_deadline_bounded"),
        ),
        sa.CheckConstraint(
            "(status = 'pending') = (answered_at IS NULL) "
            "AND (status IN ('answered', 'failed')) = (answered_by IS NOT NULL) "
            "AND (answered_at IS NULL OR answered_at >= submitted_at)",
            name=op.f("ck_kernel_calls_answered_when_final"),
        ),
        sa.CheckConstraint(
            "status = 'answered' OR (answer IS NULL AND answer_refs = '[]'::jsonb)",
            name=op.f("ck_kernel_calls_answer_only_when_answered"),
        ),
        sa.CheckConstraint(
            f"answer IS NULL OR octet_length(answer::text) <= {MAX_ANSWER_BYTES}",
            name=op.f("ck_kernel_calls_answer_bounded"),
        ),
        sa.CheckConstraint(
            _array("answer_refs", MAX_REFS), name=op.f("ck_kernel_calls_answer_refs_ids")
        ),
        sa.CheckConstraint(
            f"(status = 'failed') = (error_code IS NOT NULL) "
            f"AND (error_code IS NULL OR error_code ~ '{REASON}')",
            name=op.f("ck_kernel_calls_error_when_failed"),
        ),
        sa.CheckConstraint(
            "status <> 'answered' OR answered_at <= deadline_at",
            name=op.f("ck_kernel_calls_never_answered_late"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_kernel_calls")),
    )
    op.create_index(
        "ix_kernel_calls_pending",
        "kernel_calls",
        ["kernel_id", "submitted_at"],
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index("ix_kernel_calls_submitted_at", "kernel_calls", ["submitted_at"])
    op.execute("REVOKE ALL ON kernel_leases FROM app_rw")
    op.execute("GRANT SELECT, INSERT, DELETE ON kernel_leases TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(LEASE_COLUMNS)}) ON kernel_leases TO app_rw")
    op.execute(
        f"CREATE POLICY kernel_calls_system ON kernel_calls TO app_rw "
        f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
    )
    op.execute(
        "CREATE POLICY kernel_calls_submit ON kernel_calls FOR INSERT TO app_rw "
        f"WITH CHECK ({CLEARED} AND status = 'pending')"
    )
    op.execute(
        "CREATE POLICY kernel_calls_own ON kernel_calls FOR SELECT TO app_rw "
        f"USING (id = {CALL_ID} AND {CLEARED})"
    )
    op.execute("ALTER TABLE kernel_calls ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE kernel_calls FORCE ROW LEVEL SECURITY")
    op.execute("REVOKE ALL ON kernel_calls FROM app_rw, readonly")
    op.execute("GRANT SELECT, INSERT, DELETE ON kernel_calls TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(CALL_COLUMNS)}) ON kernel_calls TO app_rw")


def _record_columns(table: str) -> list[sa.schema.SchemaItem]:
    return [
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("dataset", sa.String(length=64), nullable=False),
        sa.Column("record_key", sa.String(length=500), nullable=False),
        sa.Column("record", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("record_sha256", sa.String(length=64), nullable=False),
        sa.Column("classification", _enum("classification", CLASSIFICATIONS), nullable=False),
        sa.Column("need_to_know", sa.String(length=32), nullable=True),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("notebook_id", sa.String(length=130), nullable=False),
        sa.Column("notebook_version", sa.Integer(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "written_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(f"dataset ~ '{DATASET}'", name=op.f(f"ck_{table}_dataset_format")),
        sa.CheckConstraint(
            "char_length(record_key) BETWEEN 1 AND 500", name=op.f(f"ck_{table}_record_key_length")
        ),
        sa.CheckConstraint(
            f"jsonb_typeof(record) = 'object' AND octet_length(record::text) <= {MAX_RECORD_BYTES}",
            name=op.f(f"ck_{table}_record_bounded"),
        ),
        sa.CheckConstraint(
            f"record_sha256 ~ '{SHA256}'", name=op.f(f"ck_{table}_record_sha256_hex")
        ),
        sa.CheckConstraint(
            f"need_to_know IS NULL OR need_to_know ~ '{TOPIC}'",
            name=op.f(f"ck_{table}_need_to_know_format"),
        ),
        sa.CheckConstraint(
            "version >= 1 AND notebook_version >= 1", name=op.f(f"ck_{table}_versions_positive")
        ),
        sa.CheckConstraint(
            f"notebook_id ~ '{NOTEBOOK_ID}'", name=op.f(f"ck_{table}_notebook_id_format")
        ),
    ]


def _records() -> None:
    op.create_table(
        "silver_records",
        *_record_columns("silver_records"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_silver_records")),
        sa.UniqueConstraint(
            "dataset", "record_key", name=op.f("uq_silver_records_dataset_record_key")
        ),
    )
    op.create_table(
        "gold_records",
        sa.Column("capability", _enum("capability", CAPABILITIES), nullable=False),
        *_record_columns("gold_records"),
        sa.CheckConstraint(
            "capability <> 'orchestration'", name=op.f("ck_gold_records_capability_has_gold")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_gold_records")),
        sa.UniqueConstraint(
            "capability",
            "dataset",
            "record_key",
            name=op.f("uq_gold_records_capability_dataset_record_key"),
        ),
    )
    op.create_index(
        "ix_silver_records_dataset_observed", "silver_records", ["dataset", "observed_at"]
    )
    op.create_index(
        "ix_gold_records_capability_dataset_observed",
        "gold_records",
        ["capability", "dataset", "observed_at"],
    )
    for table in RECORD_TABLES:
        op.execute(
            f"CREATE POLICY {table}_system ON {table} TO app_rw "
            f"USING ({SYSTEM}) WITH CHECK ({SYSTEM})"
        )
        op.execute(
            f"CREATE POLICY {table}_read ON {table} FOR SELECT TO app_rw "
            f"USING ({CLEARED} AND {KNOWN_TOPIC})"
        )
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON {table} FROM app_rw, readonly")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")
        op.execute(f"GRANT UPDATE ({', '.join(RECORD_COLUMNS)}) ON {table} TO app_rw")


def _switches() -> None:
    op.create_table(
        "gold_equivalence_runs",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("capability", _enum("capability", CAPABILITIES), nullable=False),
        sa.Column("gold_version", sa.Integer(), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("justification", sa.String(length=2000), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", _enum("equivalence_run_status", EQUIVALENCE_STATUSES), nullable=False),
        sa.Column(
            "consumers",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("compared", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("differing", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "differing_consumers",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "recorded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "capability <> 'orchestration'",
            name=op.f("ck_gold_equivalence_runs_capability_has_gold"),
        ),
        sa.CheckConstraint(
            "gold_version >= 1", name=op.f("ck_gold_equivalence_runs_version_positive")
        ),
        sa.CheckConstraint(
            JUSTIFICATION, name=op.f("ck_gold_equivalence_runs_justification_valid")
        ),
        sa.CheckConstraint(
            "status <> 'running' AND ended_at >= started_at AND recorded_at >= ended_at",
            name=op.f("ck_gold_equivalence_runs_finished"),
        ),
        sa.CheckConstraint(
            _array("consumers", 20)
            + " AND "
            + _array("differing_consumers", 20)
            + " AND differing_consumers <@ consumers",
            name=op.f("ck_gold_equivalence_runs_consumers_named"),
        ),
        sa.CheckConstraint(
            "compared >= 0 AND differing BETWEEN 0 AND compared",
            name=op.f("ck_gold_equivalence_runs_counts"),
        ),
        sa.CheckConstraint(
            "status <> 'passed' OR (compared > 0 AND differing = 0 "
            "AND differing_consumers = '[]'::jsonb)",
            name=op.f("ck_gold_equivalence_runs_passed_found_no_difference"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_gold_equivalence_runs")),
    )
    op.create_index(
        "ix_gold_equivalence_runs_capability_ended",
        "gold_equivalence_runs",
        ["capability", "ended_at"],
    )
    op.create_table(
        "capability_switches",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("capability", _enum("capability", CAPABILITIES), nullable=False),
        sa.Column("mode", _enum("capability_switch_mode", SWITCH_MODES), nullable=False),
        sa.Column("gold_version", sa.Integer(), nullable=True),
        sa.Column("equivalence_run_id", sa.Uuid(), nullable=True),
        sa.Column("justification", sa.String(length=2000), nullable=False),
        sa.Column("switched_by", sa.String(length=64), nullable=False),
        sa.Column(
            "switched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "capability <> 'orchestration'", name=op.f("ck_capability_switches_capability_has_gold")
        ),
        sa.CheckConstraint(
            "(mode = 'gold') = (gold_version IS NOT NULL) "
            "AND (mode = 'gold') = (equivalence_run_id IS NOT NULL) "
            "AND (gold_version IS NULL OR gold_version >= 1)",
            name=op.f("ck_capability_switches_gold_names_its_evidence"),
        ),
        sa.CheckConstraint(JUSTIFICATION, name=op.f("ck_capability_switches_justification_valid")),
        sa.ForeignKeyConstraint(
            ["equivalence_run_id"],
            ["gold_equivalence_runs.id"],
            name=op.f("fk_capability_switches_equivalence_run_id_gold_equivalence_runs"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_capability_switches")),
    )
    op.create_index(
        "ix_capability_switches_capability_switched",
        "capability_switches",
        ["capability", "switched_at"],
    )
    for table in APPEND_ONLY:
        op.execute(f"REVOKE ALL ON {table} FROM app_rw")
        op.execute(f"GRANT SELECT, INSERT ON {table} TO app_rw")


FLOW_CHECK_0011 = f"repository_path ~ '{FLOW_PATH}'"
FLOW_CHECKS = {
    "repository_path": (
        f"repository_path ~ '{FLOW_PATH}' OR (notebook_stem IS NOT NULL AND repository_path = "
        "'capabilities/' || capability_id || '/' || notebook_stem || '.ipynb')"
    ),
    "notebook_together": (
        "(capability_id IS NULL) = (notebook_kind IS NULL) "
        "AND (capability_id IS NULL) = (notebook_stem IS NULL)"
    ),
    "notebook_kind_of_a_flow": f"notebook_kind IS NULL OR notebook_kind IN ({_in(FLOW_KINDS)})",
    "notebook_stem_matches_kind": (
        f"notebook_stem IS NULL OR (notebook_stem ~ '^{STEM}$' "
        "AND CASE notebook_kind WHEN 'gold' THEN notebook_stem = 'gold' "
        "ELSE notebook_stem LIKE notebook_kind || '-_%' END)"
    ),
    "decide_is_a_decision_flow": (
        "notebook_kind IS NULL OR (notebook_kind = 'decide') = (decision_point IS NOT NULL)"
    ),
    "moved_from_path": (
        "moved_from_path IS NULL OR (notebook_stem IS NOT NULL "
        f"AND moved_from_path ~ '{MOVED_FROM}' AND strpos(moved_from_path, '..') = 0)"
    ),
}


def _flows() -> None:
    op.add_column("flows", sa.Column("capability_id", sa.String(length=40), nullable=True))
    op.add_column("flows", sa.Column("notebook_kind", sa.String(length=40), nullable=True))
    op.create_check_constraint(
        op.f("ck_flows_capability"), "flows", f"capability_id IN ({_in(CAPABILITIES)})"
    )
    op.create_check_constraint(
        op.f("ck_flows_notebook_kind"), "flows", f"notebook_kind IN ({_in(NOTEBOOK_KINDS)})"
    )
    op.add_column("flows", sa.Column("notebook_stem", sa.String(length=100), nullable=True))
    op.add_column("flows", sa.Column("moved_from_path", sa.String(length=200), nullable=True))
    op.alter_column(
        "flows", "repository_path", existing_type=sa.String(length=100), type_=sa.String(length=160)
    )
    op.drop_constraint(op.f("ck_flows_repository_path"), "flows", type_="check")
    for name, check in FLOW_CHECKS.items():
        op.create_check_constraint(op.f(f"ck_flows_{name}"), "flows", check)
    op.create_index(
        "ix_flows_one_per_notebook",
        "flows",
        ["capability_id", "notebook_stem"],
        unique=True,
        postgresql_where=sa.text("notebook_stem IS NOT NULL"),
    )
    for column in ("requests_sha256", "manifest_sha256"):
        op.add_column("flow_versions", sa.Column(column, sa.String(length=64), nullable=True))
        op.create_check_constraint(
            op.f(f"ck_flow_versions_{column}_hex"),
            "flow_versions",
            f"{column} IS NULL OR {column} ~ '{SHA256}'",
        )


def upgrade() -> None:
    _items()
    _outcomes()
    _kernels()
    _records()
    _switches()
    _flows()
    for _name, function in FUNCTIONS:
        op.execute(function)
    for trigger, when, table, level, function in TRIGGERS:
        op.execute(
            f"CREATE TRIGGER {trigger} {when} ON {table} "
            f"FOR EACH {level} EXECUTE FUNCTION {function}()"
        )
    op.execute(OUTCOMES_CHECK_TRIGGER)
    for function in (BRONZE_STATS, BRONZE_LINEAGE, BRONZE_PURGE):
        op.execute(function)
    op.execute(f"ALTER FUNCTION {PURGE_SIGNATURE} SET lock_timeout = '{PURGE_LOCK_TIMEOUT}'")


def _functions_0021() -> tuple[str, str, str]:
    """The definitions of 0021 the downgrade restores (as ``CREATE OR REPLACE``)."""
    path = Path(__file__).with_name("0021_layers.py")
    spec = importlib.util.spec_from_file_location("vibesoar_db_migration_0021", path)
    if spec is None or spec.loader is None:
        msg = f"cannot load {path.name}"
        raise RuntimeError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    found: list[str] = []
    for name in ("BRONZE_STATS", "BRONZE_LINEAGE", "BRONZE_PURGE"):
        value = getattr(module, name)
        if not isinstance(value, str):
            msg = f"{path.name}: {name} is not SQL"
            raise TypeError(msg)
        found.append(value.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
    return found[0], found[1], found[2]


BROKER_ROWS_LEFT = f"""
DO $$
BEGIN
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    IF EXISTS (SELECT 1 FROM bronze_events WHERE step IN ({_in(BROKER)}))
       OR EXISTS (SELECT 1 FROM bronze_evidence WHERE step IN ({_in(BROKER)})) THEN
        RAISE EXCEPTION 'Bronze holds items sealed by the broker: 0027 is not downgraded '
            'over evidence' USING ERRCODE = 'object_in_use';
    END IF;
    PERFORM set_config('{OWNER_SETTING}', '', true);
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input


def downgrade() -> None:
    op.execute(BROKER_ROWS_LEFT)
    for function in _functions_0021():
        op.execute(function)
    op.execute(f"ALTER FUNCTION {PURGE_SIGNATURE} SET lock_timeout = '{PURGE_LOCK_TIMEOUT}'")

    op.drop_index("ix_flows_one_per_notebook", table_name="flows")
    for name in reversed(FLOW_CHECKS):
        op.drop_constraint(op.f(f"ck_flows_{name}"), "flows", type_="check")
    op.create_check_constraint(op.f("ck_flows_repository_path"), "flows", FLOW_CHECK_0011)
    op.alter_column(
        "flows", "repository_path", existing_type=sa.String(length=160), type_=sa.String(length=100)
    )
    for name in ("notebook_kind", "capability"):
        op.drop_constraint(op.f(f"ck_flows_{name}"), "flows", type_="check")
    for column in ("moved_from_path", "notebook_stem", "notebook_kind", "capability_id"):
        op.drop_column("flows", column)
    for column in ("manifest_sha256", "requests_sha256"):
        op.drop_constraint(op.f(f"ck_flow_versions_{column}_hex"), "flow_versions", type_="check")
        op.drop_column("flow_versions", column)

    for table in (
        "capability_switches",
        "gold_equivalence_runs",
        "gold_records",
        "silver_records",
        "kernel_calls",
        "kernel_leases",
        "bronze_outcomes",
    ):
        op.drop_table(table)
    for name, _function in reversed(FUNCTIONS):
        op.execute(f"DROP FUNCTION IF EXISTS {name}()")

    for table in ITEM_TABLES:
        for name in NEW_ITEM_CHECKS:
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table, type_="check")
        for name, check in ITEM_CHECKS_0021.items():
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table, type_="check")
            op.create_check_constraint(op.f(f"ck_{table}_{name}"), table, check)
        op.alter_column(table, "outcome", existing_type=sa.String(length=40), nullable=False)
