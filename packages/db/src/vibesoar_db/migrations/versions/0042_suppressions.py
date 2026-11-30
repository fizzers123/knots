"""FT-030: suppressions the SOC sets inside guardrails the owners set (ADR 0025 S8).

- The configuration domain ``detection``: the checks ``ck_<table>_config_domain`` of
  ``config_versions``, ``config_activations`` and ``config_loads`` name ``rbac``, ``sla``,
  ``compliance``, ``connectors`` and ``detection`` (as 0036, 0038 and 0039 did).
- ``suppressions``: one record per suppression, ``SUP-<n>`` from
  ``suppression_number_seq``. The floors of ADR 0025 S3 are checks again: never ``high``
  or ``critical`` (SG1), never a reported mail or a portal report (SG2), at most 90 days
  after the activation (SG5), never ``cid`` (SG6), at least one detection key and never
  both entities and a service (SG11). A trigger keeps the state machine and makes the
  creator, the creating ticket and the scope immutable; every insert and update draws
  ``revision_seq`` from ``suppression_revision_seq``, which the worker's matching cache
  watches. Forced row level security follows the creating ticket. Never deleted.
- ``suppression_revisions``: each revision's scope as canonical JSON and its SHA-256, the
  preview and its hash, who requested it and when. Insert-only.
- ``suppression_matches``: one row per match (S4), insert-only. ``signal_id`` has no
  foreign key, so the signal's purge after 90 days leaves the evidence. Forced row level
  security follows the creating ticket, capped by the row's classification.
- ``suppression_counts(source)`` (``SECURITY DEFINER``, fixed ``search_path``, ``EXECUTE`` for
  ``app_rw``): the open suppressions in all and of one source, for the global limits of the
  guardrails (``maxActive``, ``maxActivePerSource``), counts only.
- ``signals.suppression_id``: the suppression that hid the signal (``suppressed``) or
  lowered the priority of the work item it opened (``correlated``).

Nothing is written: no suppression exists after this revision, and ``signals.suppression_id``
is null everywhere, so version 1 changes no outcome (S7). The daily match digests
(``suppression_match_days``) and the approvals subject ``suppression`` come with step 2b.

The downgrade drops the three tables and the column, and restores 0039's checks; it fails
while a row of ``detection`` exists in the life cycle tables.

Revision ID: 0042
Revises: 0041 (FT-012's notebook tier paths)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0042"
down_revision: str | None = "0041"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONFIG_TABLES = ("config_versions", "config_activations", "config_loads")
DOMAINS_0039 = ("rbac", "sla", "compliance", "connectors")
DOMAINS = ("rbac", "sla", "compliance", "connectors", "detection")
"""``ConfigDomainId`` as at this revision."""

STATES = (
    "requested",
    "active",
    "suspended",
    "expired",
    "ended",
    "rejected",
    "withdrawn",
    "lapsed",
)
TRANSITIONS = (
    ("requested", "active"),
    ("requested", "rejected"),
    ("requested", "withdrawn"),
    ("requested", "lapsed"),
    ("active", "suspended"),
    ("active", "expired"),
    ("active", "ended"),
    ("suspended", "active"),
    ("suspended", "expired"),
    ("suspended", "ended"),
)
"""ADR 0025 S2 and S4: a suspended suppression is resumed or ended; the last five states
are final. A renewal stays ``active`` (or resumes from ``suspended``) with ``revision + 1``."""
WIDTHS = ("entities", "service", "source_rule")
OUTCOMES = ("suppress", "downgrade")
REVIEW_REASONS = ("review_required", "guardrails_changed", "suspended_all")
MATCH_OUTCOMES = ("suppressed", "downgraded", "joined_open_case", "canary_not_suppressed")
CLASSIFICATIONS = ("internal", "confidential", "cid")
SIGNAL_KINDS = ("alert", "event", "reported_mail", "portal_report")
SIGNAL_SEVERITIES = ("informational", "low", "medium", "high", "critical")
SYSTEM = "vibesoar_system_scope()"
CLEARED = (
    "classification_rank(classification) <= classification_rank("
    "coalesce(current_setting('vibesoar.max_classification', true), 'internal'))"
)
BY_TICKET = "EXISTS (SELECT 1 FROM tickets t WHERE t.id = suppressions.ticket_id)"
BY_SUPPRESSION = (
    "EXISTS (SELECT 1 FROM suppressions s WHERE s.id = suppression_revisions.suppression_id)"
)
MATCH_BY_TICKET = (
    "EXISTS (SELECT 1 FROM suppressions s JOIN tickets t ON t.id = s.ticket_id "
    "WHERE s.id = suppression_matches.suppression_id)"
)


def _enum(name: str, values: Sequence[str]) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def _transitions() -> str:
    return ", ".join(f"('{a}', '{b}')" for a, b in TRANSITIONS)


GUARD = f"""
CREATE FUNCTION suppressions_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a suppression is never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.revision_seq := nextval('suppression_revision_seq');
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'requested' OR NEW.revision <> 1 OR NEW.renewals <> 0 THEN
            RAISE EXCEPTION 'a suppression starts as a request, revision 1'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.ticket_id IS DISTINCT FROM OLD.ticket_id
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.source_id IS DISTINCT FROM OLD.source_id OR NEW.kinds IS DISTINCT FROM OLD.kinds
       OR NEW.severities IS DISTINCT FROM OLD.severities
       OR NEW.detection_category IS DISTINCT FROM OLD.detection_category
       OR NEW.detection_title IS DISTINCT FROM OLD.detection_title
       OR NEW.detection_title_prefix IS DISTINCT FROM OLD.detection_title_prefix
       OR NEW.detection_rule_id IS DISTINCT FROM OLD.detection_rule_id
       OR NEW.entity_ids IS DISTINCT FROM OLD.entity_ids
       OR NEW.service_id IS DISTINCT FROM OLD.service_id
       OR NEW.width IS DISTINCT FROM OLD.width OR NEW.outcome IS DISTINCT FROM OLD.outcome
       OR NEW.reason IS DISTINCT FROM OLD.reason
       OR NEW.classification IS DISTINCT FROM OLD.classification THEN
        RAISE EXCEPTION 'the scope, home and creator of a suppression never change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.revision < OLD.revision OR NEW.renewals < OLD.renewals THEN
        RAISE EXCEPTION 'revisions and renewals only count up' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state IS DISTINCT FROM OLD.state
       AND (OLD.state::text, NEW.state::text) NOT IN ({_transitions()}) THEN
        RAISE EXCEPTION 'a suppression never goes from % to %', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state IN ('expired', 'ended', 'rejected', 'withdrawn', 'lapsed') THEN
        RAISE EXCEPTION 'a finished suppression never changes' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

COUNTS = """
CREATE FUNCTION suppression_counts(p_source text) RETURNS TABLE (total bigint, for_source bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    -- Opens the owner's SELECT policy on suppressions for this query only (as
    -- signal_stats does): the limits of the guardrails are global, never per reader.
    PERFORM set_config('vibesoar.suppression_counts', 'on', true);
    RETURN QUERY
    SELECT count(*)::bigint, (count(*) FILTER (WHERE s.source_id = p_source))::bigint
    FROM suppressions s
    WHERE s.state IN ('requested', 'active', 'suspended');
    PERFORM set_config('vibesoar.suppression_counts', '', true);
END
$$
"""
COUNTS_SIGNATURE = "suppression_counts(text)"

APPEND_ONLY = """
CREATE FUNCTION suppression_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is insert-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$
"""


def _replace_checks(domains: Sequence[str]) -> None:
    allowed = ", ".join(f"'{d}'" for d in domains)
    for table in CONFIG_TABLES:
        name = op.f(f"ck_{table}_config_domain")
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, f"domain IN ({allowed})")


def _suppressions() -> None:
    op.execute("CREATE SEQUENCE suppression_number_seq START WITH 1")
    op.execute("CREATE SEQUENCE suppression_revision_seq START WITH 1")
    op.create_table(
        "suppressions",
        sa.Column("id", sa.String(length=20), nullable=False),
        sa.Column("revision", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("state", _enum("suppression_state", STATES), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("kinds", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("severities", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("detection_category", sa.String(length=64), nullable=True),
        sa.Column("detection_title", sa.String(length=300), nullable=True),
        sa.Column("detection_title_prefix", sa.String(length=300), nullable=True),
        sa.Column("detection_rule_id", sa.String(length=64), nullable=True),
        sa.Column(
            "entity_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("service_id", sa.String(length=7), nullable=True),
        sa.Column("width", _enum("suppression_width", WIDTHS), nullable=False),
        sa.Column("outcome", _enum("suppression_outcome", OUTCOMES), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("renewals", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("classification", _enum("classification", CLASSIFICATIONS), nullable=False),
        sa.Column("guardrails_version", sa.String(length=40), nullable=False),
        sa.Column(
            "review_reason", _enum("suppression_review_reason", REVIEW_REASONS), nullable=True
        ),
        sa.Column("ended_by", sa.String(length=64), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("end_reason", sa.String(length=500), nullable=True),
        sa.Column(
            "revision_seq",
            sa.BigInteger(),
            server_default=sa.text("nextval('suppression_revision_seq')"),
            nullable=False,
        ),
        sa.CheckConstraint("id ~ '^SUP-[1-9][0-9]{0,8}$'", name=op.f("ck_suppressions_id_format")),
        sa.CheckConstraint(
            "revision >= 1 AND renewals >= 0", name=op.f("ck_suppressions_counts_positive")
        ),
        sa.CheckConstraint(
            "starts_at IS NULL OR (expires_at > starts_at "
            "AND expires_at <= starts_at + interval '90 days')",
            name=op.f("ck_suppressions_expiry_bounded"),
        ),
        sa.CheckConstraint(
            "state <> 'active' OR starts_at IS NOT NULL",
            name=op.f("ck_suppressions_active_has_started"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(kinds) = 'array' AND jsonb_array_length(kinds) >= 1 "
            "AND NOT kinds ?| array['reported_mail', 'portal_report']",
            name=op.f("ck_suppressions_kinds_suppressible"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(severities) = 'array' AND jsonb_array_length(severities) >= 1 "
            "AND NOT severities ?| array['high', 'critical']",
            name=op.f("ck_suppressions_severities_suppressible"),
        ),
        sa.CheckConstraint(
            "coalesce(detection_category, detection_title, detection_title_prefix, "
            "detection_rule_id) IS NOT NULL",
            name=op.f("ck_suppressions_detection_key"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(entity_ids) = 'array' "
            "AND (jsonb_array_length(entity_ids) = 0 OR service_id IS NULL)",
            name=op.f("ck_suppressions_entities_or_service"),
        ),
        sa.CheckConstraint("classification <> 'cid'", name=op.f("ck_suppressions_never_cid")),
        sa.CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 500 AND reason = btrim(reason) "
            "AND reason !~ '[\\x01-\\x1f\\x7f]'",
            name=op.f("ck_suppressions_reason_plain"),
        ),
        sa.CheckConstraint(
            "(state = 'suspended') = (review_reason IS NOT NULL)",
            name=op.f("ck_suppressions_review_reason_suspended"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f("fk_suppressions_ticket_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_suppressions_created_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["ended_by"], ["users.id"], name=op.f("fk_suppressions_ended_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_suppressions")),
    )
    op.create_index("ix_suppressions_ticket_id", "suppressions", ["ticket_id"])
    op.create_index("ix_suppressions_source_id_state", "suppressions", ["source_id", "state"])
    op.execute(GUARD)
    op.execute(
        "CREATE TRIGGER suppressions_guard BEFORE INSERT OR UPDATE OR DELETE ON suppressions "
        "FOR EACH ROW EXECUTE FUNCTION suppressions_guard()"
    )
    op.execute(
        f"CREATE POLICY suppressions_by_ticket ON suppressions TO app_rw "
        f"USING ({SYSTEM} OR {BY_TICKET}) WITH CHECK ({SYSTEM} OR {BY_TICKET})"
    )
    op.execute(
        "CREATE POLICY suppressions_counts ON suppressions FOR SELECT TO CURRENT_USER "
        "USING (coalesce(current_setting('vibesoar.suppression_counts', true), '') = 'on')"
    )


def _revisions() -> None:
    op.create_table(
        "suppression_revisions",
        sa.Column("suppression_id", sa.String(length=20), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("scope", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("scope_sha256", sa.String(length=64), nullable=False),
        sa.Column("outcome", _enum("suppression_outcome", OUTCOMES), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("preview", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("preview_sha256", sa.String(length=64), nullable=True),
        sa.Column("guardrails_version", sa.String(length=40), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "revision >= 1", name=op.f("ck_suppression_revisions_revision_positive")
        ),
        sa.CheckConstraint(
            "scope_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_suppression_revisions_scope_sha256_hex"),
        ),
        sa.CheckConstraint(
            "preview_sha256 IS NULL OR preview_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_suppression_revisions_preview_sha256_hex"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(scope) = 'object'", name=op.f("ck_suppression_revisions_scope_object")
        ),
        sa.ForeignKeyConstraint(
            ["suppression_id"],
            ["suppressions.id"],
            name=op.f("fk_suppression_revisions_suppression_id_suppressions"),
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"],
            ["users.id"],
            name=op.f("fk_suppression_revisions_requested_by_users"),
        ),
        sa.PrimaryKeyConstraint(
            "suppression_id", "revision", name=op.f("pk_suppression_revisions")
        ),
    )
    op.execute(
        "CREATE POLICY suppression_revisions_by_suppression ON suppression_revisions TO app_rw "
        f"USING ({SYSTEM} OR {BY_SUPPRESSION}) WITH CHECK ({SYSTEM} OR {BY_SUPPRESSION})"
    )


def _matches() -> None:
    op.create_table(
        "suppression_matches",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("suppression_id", sa.String(length=20), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("signal_id", sa.Uuid(), nullable=True),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("external_id", sa.String(length=200), nullable=False),
        sa.Column("kind", _enum("signal_kind", SIGNAL_KINDS), nullable=False),
        sa.Column("severity", _enum("signal_severity", SIGNAL_SEVERITIES), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "matched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "entity_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("classification", _enum("classification", CLASSIFICATIONS), nullable=False),
        sa.Column("outcome", _enum("suppression_match_outcome", MATCH_OUTCOMES), nullable=False),
        sa.Column("ticket_id", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "jsonb_typeof(entity_ids) = 'array'",
            name=op.f("ck_suppression_matches_entity_ids_array"),
        ),
        sa.CheckConstraint(
            "outcome <> 'joined_open_case' OR ticket_id IS NOT NULL",
            name=op.f("ck_suppression_matches_joined_has_ticket"),
        ),
        sa.ForeignKeyConstraint(
            ["suppression_id"],
            ["suppressions.id"],
            name=op.f("fk_suppression_matches_suppression_id_suppressions"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_suppression_matches")),
    )
    op.create_index(
        "ix_suppression_matches_suppression_id_matched_at",
        "suppression_matches",
        ["suppression_id", "matched_at"],
    )
    op.create_index(
        "ix_suppression_matches_entity_ids",
        "suppression_matches",
        ["entity_ids"],
        postgresql_using="gin",
        postgresql_ops={"entity_ids": "jsonb_path_ops"},
    )
    op.execute(
        "CREATE POLICY suppression_matches_by_ticket ON suppression_matches TO app_rw "
        f"USING ({SYSTEM} OR (({CLEARED}) AND {MATCH_BY_TICKET})) WITH CHECK ({SYSTEM})"
    )


def _signals() -> None:
    op.add_column(
        "signals",
        sa.Column(
            "suppression_id",
            sa.String(length=20),
            nullable=True,
            comment="The SOC suppression that hid it, or lowered the priority of the work item "
            "it opened (migration 0042, FT-030).",
        ),
    )
    op.create_foreign_key(
        op.f("fk_signals_suppression_id_suppressions"),
        "signals",
        "suppressions",
        ["suppression_id"],
        ["id"],
    )
    op.create_index(
        "ix_signals_suppression_id",
        "signals",
        ["suppression_id"],
        postgresql_where=sa.text("suppression_id IS NOT NULL"),
    )
    op.create_check_constraint(
        op.f("ck_signals_suppression_disposition"),
        "signals",
        "suppression_id IS NULL OR disposition = 'suppressed' "
        "OR (disposition = 'correlated' AND ticket_id IS NOT NULL)",
    )


def upgrade() -> None:
    _replace_checks(DOMAINS)
    _suppressions()
    _revisions()
    _matches()
    op.execute(APPEND_ONLY)
    for table in ("suppression_revisions", "suppression_matches"):
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION suppression_append_only()"
        )
    for table in ("suppressions", "suppression_revisions", "suppression_matches"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
    op.execute("REVOKE DELETE, TRUNCATE ON suppressions FROM app_rw")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON suppression_revisions FROM app_rw")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON suppression_matches FROM app_rw")
    op.execute(COUNTS)
    op.execute(f"REVOKE ALL ON FUNCTION {COUNTS_SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {COUNTS_SIGNATURE} TO app_rw")
    _signals()


def downgrade() -> None:
    op.drop_constraint(op.f("ck_signals_suppression_disposition"), "signals", type_="check")
    op.drop_index("ix_signals_suppression_id", table_name="signals")
    op.drop_constraint(
        op.f("fk_signals_suppression_id_suppressions"), "signals", type_="foreignkey"
    )
    op.drop_column("signals", "suppression_id")
    op.execute(f"DROP FUNCTION {COUNTS_SIGNATURE}")
    op.drop_index("ix_suppression_matches_entity_ids", table_name="suppression_matches")
    op.drop_index(
        "ix_suppression_matches_suppression_id_matched_at", table_name="suppression_matches"
    )
    op.drop_table("suppression_matches")
    op.drop_table("suppression_revisions")
    op.drop_index("ix_suppressions_source_id_state", table_name="suppressions")
    op.drop_index("ix_suppressions_ticket_id", table_name="suppressions")
    op.drop_table("suppressions")
    op.execute("DROP FUNCTION suppression_append_only()")
    op.execute("DROP FUNCTION suppressions_guard()")
    op.execute("DROP SEQUENCE suppression_revision_seq")
    op.execute("DROP SEQUENCE suppression_number_seq")
    _replace_checks(DOMAINS_0039)
