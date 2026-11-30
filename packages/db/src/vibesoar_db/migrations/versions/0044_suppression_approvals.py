"""FT-030 step 2b: the suppressions' approvals, renewals, reviews and daily digests
(ADR 0025 S2, S4, S5).

- ``approvals.subject_type`` gains ``suppression``: one row per decision on a revision,
  subject id ``SUP-<n>:<revision>``, step 1 for ``peer`` and 2 for ``soc_lead``. The rows
  are written when a person decides (the table's ``four_eyes`` check keeps the creator out);
  what waits is derived from the record, so nothing dangles when a request lapses.
- ``suppressions.pending_revision``: the revision that waits for its approvals while the
  record stays in force (a renewal: the next unused revision number, above ``revision``;
  only while ``active`` or ``suspended``). ``suppressions.reminded_expires_at``: the
  expiry the three-day reminder was sent for, so it is sent once per expiry.
  ``reviewed_by``, ``reviewed_at`` and ``review_note``: the SOC lead who last resumed or ended it
  after a review, and their note.
- ``suppression_revisions.approval_steps`` and ``.requester_roles``: the steps the request
  needed under the guardrails in force at the request, and the roles its requester worked
  in (an approval is decided by the stricter of the request's guardrails and the ones in
  force, ADR 0017 G4 for requests in flight).
- ``suppression_match_days``: one row per suppression and UTC day with matches, written once
  by the sweep after the day ended: the count per outcome, the first and last match, the
  SHA-256 of the day's sorted match ids and when it was noted. Insert-only.
- ``suppression_reviews``: one row per review trigger (a later true positive, a flagged
  match with the analyst's note, the volume of a day, a SOC lead's suspend-all with its
  reason), unique per suppression and trigger reference, so one incident triggers a
  suppression's review once. Insert-only.
- ``ix_suppression_matches_matched_at``: the sweep's daily digest reads one day of matches.

Both new tables have forced row level security following the suppression (so the creating
ticket), as ``suppression_revisions`` does. Nothing is written by this revision.

The downgrade drops the tables and columns and restores 0021's subject types; it fails
while an approval of a suppression exists.

Revision ID: 0044
Revises: 0043 (FT-031's response domain; renumbered at merge if the order changes)
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0044"
down_revision: str | None = "0043"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SUBJECT_TYPES_0021 = (
    "ticket",
    "action_run",
    "access_session",
    "config_version",
    "connector_version",
    "layer_backend",
)
SUBJECT_TYPES = (*SUBJECT_TYPES_0021, "suppression")
TRIGGERS = ("true_positive", "flagged", "volume", "suspended_all")
SYSTEM = "vibesoar_system_scope()"
BY_SUPPRESSION = "EXISTS (SELECT 1 FROM suppressions s WHERE s.id = {table}.suppression_id)"
NEW_TABLES = ("suppression_match_days", "suppression_reviews")


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _subject_types(values: Sequence[str]) -> None:
    name = op.f("ck_approvals_approval_subject_type")
    op.drop_constraint(name, "approvals", type_="check")
    op.create_check_constraint(name, "approvals", f"subject_type IN ({_in(values)})")


def _columns() -> None:
    op.add_column(
        "suppressions",
        sa.Column(
            "pending_revision",
            sa.Integer(),
            nullable=True,
            comment="The renewal that waits for its approvals (above revision), FT-030 step 2b.",
        ),
    )
    op.add_column(
        "suppressions",
        sa.Column(
            "reminded_expires_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="The expiry the three-day reminder was sent for.",
        ),
    )
    op.add_column("suppressions", sa.Column("reviewed_by", sa.String(length=64), nullable=True))
    op.create_foreign_key(
        op.f("fk_suppressions_reviewed_by_users"), "suppressions", "users", ["reviewed_by"], ["id"]
    )
    op.add_column(
        "suppressions", sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("suppressions", sa.Column("review_note", sa.String(length=500), nullable=True))
    op.create_check_constraint(
        op.f("ck_suppressions_review_note_plain"),
        "suppressions",
        "review_note IS NULL OR (char_length(review_note) BETWEEN 20 AND 500 "
        "AND review_note = btrim(review_note) AND review_note !~ '[\\x01-\\x1f\\x7f]' "
        "AND reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_suppressions_pending_revision_next"),
        "suppressions",
        "pending_revision IS NULL OR (pending_revision > revision "
        "AND state IN ('active', 'suspended'))",
    )
    op.add_column(
        "suppression_revisions",
        sa.Column(
            "approval_steps",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[\"peer\"]'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "suppression_revisions",
        sa.Column(
            "requester_roles",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_suppression_revisions_approval_steps_known"),
        "suppression_revisions",
        "jsonb_typeof(approval_steps) = 'array' AND approval_steps ? 'peer' "
        'AND approval_steps <@ \'["peer", "soc_lead"]\'::jsonb',
    )
    op.create_check_constraint(
        op.f("ck_suppression_revisions_requester_roles_array"),
        "suppression_revisions",
        "jsonb_typeof(requester_roles) = 'array'",
    )


def _match_days() -> None:
    op.create_table(
        "suppression_match_days",
        sa.Column("suppression_id", sa.String(length=20), nullable=False),
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("suppressed", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("downgraded", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("joined_open_case", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "canary_not_suppressed", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("first_match_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_match_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("digest_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "noted_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "suppressed >= 0 AND downgraded >= 0 AND joined_open_case >= 0 "
            "AND canary_not_suppressed >= 0 "
            "AND suppressed + downgraded + joined_open_case + canary_not_suppressed >= 1",
            name=op.f("ck_suppression_match_days_counts"),
        ),
        sa.CheckConstraint(
            "digest_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_suppression_match_days_digest_sha256_hex"),
        ),
        sa.CheckConstraint(
            "last_match_at >= first_match_at",
            name=op.f("ck_suppression_match_days_last_after_first"),
        ),
        sa.ForeignKeyConstraint(
            ["suppression_id"],
            ["suppressions.id"],
            name=op.f("fk_suppression_match_days_suppression_id_suppressions"),
        ),
        sa.PrimaryKeyConstraint("suppression_id", "day", name=op.f("pk_suppression_match_days")),
    )


def _reviews() -> None:
    op.create_table(
        "suppression_reviews",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("suppression_id", sa.String(length=20), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "trigger",
            sa.Enum(
                *TRIGGERS,
                name="suppression_review_trigger",
                native_enum=False,
                create_constraint=True,
                length=40,
            ),
            nullable=False,
        ),
        sa.Column("trigger_ref", sa.String(length=80), nullable=False),
        sa.Column("ticket_id", sa.String(length=32), nullable=True),
        sa.Column("match_id", sa.BigInteger(), nullable=True),
        sa.Column("triggered_by", sa.String(length=64), nullable=True),
        sa.Column("note", sa.String(length=500), nullable=True),
        sa.Column(
            "triggered_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "trigger <> 'flagged' OR (match_id IS NOT NULL AND triggered_by IS NOT NULL)",
            name=op.f("ck_suppression_reviews_flag_names_match"),
        ),
        sa.ForeignKeyConstraint(
            ["suppression_id"],
            ["suppressions.id"],
            name=op.f("fk_suppression_reviews_suppression_id_suppressions"),
        ),
        sa.ForeignKeyConstraint(
            ["match_id"],
            ["suppression_matches.id"],
            name=op.f("fk_suppression_reviews_match_id_suppression_matches"),
        ),
        sa.ForeignKeyConstraint(
            ["triggered_by"],
            ["users.id"],
            name=op.f("fk_suppression_reviews_triggered_by_users"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_suppression_reviews")),
        sa.UniqueConstraint(
            "suppression_id",
            "trigger_ref",
            name=op.f("uq_suppression_reviews_suppression_id_trigger_ref"),
        ),
    )


def upgrade() -> None:
    _subject_types(SUBJECT_TYPES)
    _columns()
    _match_days()
    _reviews()
    op.create_index("ix_suppression_matches_matched_at", "suppression_matches", ["matched_at"])
    for table in NEW_TABLES:
        check = BY_SUPPRESSION.format(table=table)
        op.execute(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION suppression_append_only()"
        )
        op.execute(
            f"CREATE POLICY {table}_by_suppression ON {table} TO app_rw "
            f"USING ({SYSTEM} OR {check}) WITH CHECK ({SYSTEM} OR {check})"
        )
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"REVOKE ALL ON {table} FROM PUBLIC")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM app_rw")


def downgrade() -> None:
    op.drop_index("ix_suppression_matches_matched_at", table_name="suppression_matches")
    op.drop_table("suppression_reviews")
    op.drop_table("suppression_match_days")
    op.drop_constraint(
        op.f("ck_suppression_revisions_requester_roles_array"),
        "suppression_revisions",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_suppression_revisions_approval_steps_known"),
        "suppression_revisions",
        type_="check",
    )
    op.drop_column("suppression_revisions", "requester_roles")
    op.drop_column("suppression_revisions", "approval_steps")
    op.drop_constraint(op.f("ck_suppressions_pending_revision_next"), "suppressions", type_="check")
    op.drop_constraint(op.f("ck_suppressions_review_note_plain"), "suppressions", type_="check")
    op.drop_constraint(
        op.f("fk_suppressions_reviewed_by_users"), "suppressions", type_="foreignkey"
    )
    op.drop_column("suppressions", "review_note")
    op.drop_column("suppressions", "reviewed_at")
    op.drop_column("suppressions", "reviewed_by")
    op.drop_column("suppressions", "reminded_expires_at")
    op.drop_column("suppressions", "pending_revision")
    _subject_types(SUBJECT_TYPES_0021)
