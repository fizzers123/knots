"""AN-071: the content lint's stored findings and the audited waiver of a blocking finding.

``lint_results``
    The findings of one content item (a notebook, a legacy flow's notebook, a connector
    action script, a detection rule file) per content hash and rule set
    (``content_kind``, ``content_sha256``, ``rules_sha256``: unique). Written by the sync,
    or by the gate when the rule set changed since; never changed or deleted (a trigger).
    The findings are the engine's: rule ids, locations, messages and fixes that never quote
    a value of the content (AN-070). ``SELECT, INSERT`` for ``app_rw``, ``SELECT`` for
    ``readonly``.

``lint_waivers``
    As ``notebook_shadow_waivers`` (migration 0061): a request (the requester, the reason as
    Markdown, the expiry) and one decision by another person, from ``requested`` to
    ``approved`` or ``rejected`` once (a trigger), never by the requester (a check). A row
    binds to the version row (``version_ref``: a ``connector_versions`` id, or
    ``<flow id>:<version>`` for a flow version), the content hash, the rule and the
    location. Its expiry is after the request and at most 90 days after it (a check). At
    most one ``requested`` row per binding (a partial unique index); whether an approved
    one has expired is the policy's (``vibesoar_policy.lint``). Never deleted (the trigger
    refuses it, for the owner too), nothing of the request ever changes. ``SELECT, INSERT``
    and ``UPDATE`` of the decision columns for ``app_rw``, ``SELECT`` for ``readonly``.

Nothing is written. The downgrade fails while a row of either table exists.

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops the waivers table, which takes its trigger, indexes and grants with it.

Revision ID: 0066
Revises: 0065 (AN-074; the orchestrator sequences it at merge).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RESULTS = "lint_results"
WAIVERS = "lint_waivers"

CONTENT_KINDS = ("notebook", "legacy_flow", "action_script", "detection_rule")
SUBJECT_KINDS = ("notebook", "flow", "connector")
STATUSES = ("requested", "approved", "rejected")
DECISION_COLUMNS = ("status", "decided_by", "decided_at", "decision_note")
SHA256 = "^[0-9a-f]{64}$"
RULE_ID = "^(KL|BL)-[1-9][0-9]{0,3}$"
LOCATION = "^[ -~]+$"
"""Printable ASCII; its length is a separate check (PostgreSQL bounds a repetition at 255)."""
MAX_DAYS = 90


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


RESULTS_GUARD = f"""
CREATE FUNCTION {RESULTS}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'lint results are written once, never changed or deleted'
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""

WAIVERS_GUARD = f"""
CREATE FUNCTION {WAIVERS}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'lint waivers are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.id, NEW.subject_kind, NEW.subject_id, NEW.version, NEW.version_ref,
        NEW.content_sha256, NEW.rule_id, NEW.location, NEW.requested_by, NEW.requested_at,
        NEW.expires_at, NEW.reason)
       IS DISTINCT FROM
       (OLD.id, OLD.subject_kind, OLD.subject_id, OLD.version, OLD.version_ref,
        OLD.content_sha256, OLD.rule_id, OLD.location, OLD.requested_by, OLD.requested_at,
        OLD.expires_at, OLD.reason)
    THEN
        RAISE EXCEPTION 'a lint waiver never changes what it asked'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.status, NEW.decided_by, NEW.decided_at, NEW.decision_note)
       IS DISTINCT FROM (OLD.status, OLD.decided_by, OLD.decided_at, OLD.decision_note)
    THEN
        IF NOT (OLD.status = 'requested' AND NEW.status IN ('approved', 'rejected')) THEN
            RAISE EXCEPTION 'a lint waiver is decided once, from requested'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""


def _results() -> None:
    op.create_table(
        RESULTS,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("content_kind", sa.String(length=32), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("rules_sha256", sa.String(length=64), nullable=False),
        sa.Column("findings", postgresql.JSONB(), nullable=False),
        sa.Column("ruff_ran", sa.Boolean(), nullable=False),
        sa.Column("linted_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            f"content_kind IN ({_in(CONTENT_KINDS)})", name=op.f(f"ck_{RESULTS}_content_kind")
        ),
        sa.CheckConstraint(
            f"content_sha256 ~ '{SHA256}' AND rules_sha256 ~ '{SHA256}'",
            name=op.f(f"ck_{RESULTS}_sha256_hex"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(findings) = 'array'", name=op.f(f"ck_{RESULTS}_findings_array")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{RESULTS}")),
        sa.UniqueConstraint(
            "content_kind", "content_sha256", "rules_sha256", name="uq_lint_results_content"
        ),
    )
    op.execute(RESULTS_GUARD)
    op.execute(
        f"CREATE TRIGGER {RESULTS}_guard BEFORE UPDATE OR DELETE ON {RESULTS} "
        f"FOR EACH ROW EXECUTE FUNCTION {RESULTS}_guard()"
    )
    op.execute(f"REVOKE ALL ON {RESULTS} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {RESULTS} TO app_rw")
    op.execute(f"GRANT SELECT ON {RESULTS} TO readonly")


def _waivers() -> None:
    op.create_table(
        WAIVERS,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("subject_kind", sa.String(length=16), nullable=False),
        sa.Column("subject_id", sa.String(length=200), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("version_ref", sa.String(length=200), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=16), nullable=False),
        sa.Column("location", sa.String(length=300), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="requested", nullable=False),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), server_default="", nullable=False),
        sa.CheckConstraint(f"status IN ({_in(STATUSES)})", name=op.f(f"ck_{WAIVERS}_status")),
        sa.CheckConstraint(
            f"subject_kind IN ({_in(SUBJECT_KINDS)})", name=op.f(f"ck_{WAIVERS}_subject_kind")
        ),
        sa.CheckConstraint("version >= 1", name=op.f(f"ck_{WAIVERS}_version_positive")),
        sa.CheckConstraint(
            f"content_sha256 ~ '{SHA256}'", name=op.f(f"ck_{WAIVERS}_content_sha256_hex")
        ),
        sa.CheckConstraint(f"rule_id ~ '{RULE_ID}'", name=op.f(f"ck_{WAIVERS}_rule_id")),
        sa.CheckConstraint(
            f"char_length(location) BETWEEN 1 AND 300 AND location ~ '{LOCATION}'",
            name=op.f(f"ck_{WAIVERS}_location"),
        ),
        sa.CheckConstraint(
            "expires_at > requested_at "
            f"AND expires_at <= requested_at + interval '{MAX_DAYS} days'",
            name=op.f(f"ck_{WAIVERS}_expiry"),
        ),
        sa.CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 2000 AND char_length(decision_note) <= 2000",
            name=op.f(f"ck_{WAIVERS}_text_length"),
        ),
        sa.CheckConstraint(
            "(decided_by IS NULL) = (decided_at IS NULL) "
            "AND (decided_by IS NULL) = (status = 'requested') "
            "AND (status = 'requested' OR char_length(decision_note) >= 20)",
            name=op.f(f"ck_{WAIVERS}_decided_together"),
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by", name=op.f(f"ck_{WAIVERS}_four_eyes")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f(f"fk_{WAIVERS}_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["users.id"], name=op.f(f"fk_{WAIVERS}_decided_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{WAIVERS}")),
    )
    op.create_index(
        "ix_lint_waivers_subject",
        WAIVERS,
        ["subject_kind", "subject_id", "version", "requested_at"],
    )
    op.create_index(
        "ux_lint_waivers_one_open",
        WAIVERS,
        ["version_ref", "content_sha256", "rule_id", "location"],
        unique=True,
        postgresql_where=sa.text("status = 'requested'"),
    )
    op.execute(WAIVERS_GUARD)
    op.execute(
        f"CREATE TRIGGER {WAIVERS}_guard BEFORE UPDATE OR DELETE ON {WAIVERS} "
        f"FOR EACH ROW EXECUTE FUNCTION {WAIVERS}_guard()"
    )
    op.execute(f"REVOKE ALL ON {WAIVERS} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {WAIVERS} TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(DECISION_COLUMNS)}) ON {WAIVERS} TO app_rw")
    op.execute(f"GRANT SELECT ON {WAIVERS} TO readonly")


def upgrade() -> None:
    _results()
    _waivers()


DOWNGRADE_REFUSED = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {RESULTS}) OR EXISTS (SELECT 1 FROM {WAIVERS}) THEN
        RAISE EXCEPTION 'lint findings or waivers exist: the downgrade would lose them';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(DOWNGRADE_REFUSED)
    op.drop_table(WAIVERS)
    op.drop_table(RESULTS)
    op.execute(f"DROP FUNCTION IF EXISTS {WAIVERS}_guard()")
    op.execute(f"DROP FUNCTION IF EXISTS {RESULTS}_guard()")
