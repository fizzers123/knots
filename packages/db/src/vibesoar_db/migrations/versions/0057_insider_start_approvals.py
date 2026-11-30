"""AN-044: Legal's approval before a whistleblowing case leaves ``open`` (ADR 0029 IR2).

ADR 0029's trigger table: a ``whistleblowing_report`` case is opened by a member of the
owning team "with Legal's approval before the case leaves ``open``". AN-022 refused the
start (``legal_approval_missing``) with no way to record that approval; this is its table.

Value sets
    ``ck_approvals_approval_subject_type`` gains ``insider_start``; every earlier subject
    type stays.

``insider_start_approvals``
    A request by the owning team and Legal's one decision, never by the requester (a
    check), from ``requested`` to ``approved`` or ``rejected`` once (a trigger), the shape of
    0056's ``insider_collections`` and ``insider_extensions``. It has **no free text**: the
    report stays in the whistleblowing system; Legal's note is the ``approvals`` row of
    subject ``insider_start`` (the step). At most one request is ``requested`` per case
    (a partial unique index). Never deleted (the trigger refuses it, for the owner too).
    Forced row level security: a row is visible when its case's ticket is (as 0056);
    ``SELECT, INSERT, UPDATE`` for ``app_rw``, nothing for ``readonly``.

Nothing is written. The downgrade fails while a row exists or an approval of subject
``insider_start`` exists (it would lose Legal's decisions).

Value sets are frozen as at this revision: a migration never imports live enums.

On downgrade the owner sees the rows only without FORCE (no owner policy); a refusal rolls
it back. The downgrade drops the table, which takes its policy, trigger, indexes and grants
with it.

Revision ID: 0057
Revises: 0056 (renumbered at merge if another 0057 lands first).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0057"
down_revision: str | None = "0056"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "insider_start_approvals"
CASES = "insider_cases"

SUBJECT_TYPES_0050 = (
    "ticket", "action_run", "access_session", "config_version", "connector_version",
    "layer_backend", "suppression", "breach_assessment", "breach_draft", "breach_notice",
    "insider_reveal", "insider_collection", "insider_extension", "legal_hold_release",
)  # fmt: skip  # the value set as written at this revision
SUBJECT_TYPES = (*SUBJECT_TYPES_0050, "insider_start")
REQUEST_STATUSES = ("requested", "approved", "rejected")
SUBJECT_CHECK = "ck_approvals_approval_subject_type"
VISIBLE = f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.case_id)"  # noqa: S608 - constants


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _subjects(values: Sequence[str]) -> None:
    op.execute(
        f"ALTER TABLE approvals DROP CONSTRAINT {SUBJECT_CHECK}, "
        f"ADD CONSTRAINT {SUBJECT_CHECK} CHECK (subject_type IN ({_in(values)}))"
    )


GUARD = f"""
CREATE FUNCTION {TABLE}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'insider case requests are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.id, NEW.case_id, NEW.requested_by, NEW.requested_at)
       IS DISTINCT FROM (OLD.id, OLD.case_id, OLD.requested_by, OLD.requested_at)
    THEN
        RAISE EXCEPTION 'an insider case request never changes what it asked'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status
       OR (NEW.decided_by, NEW.decided_at) IS DISTINCT FROM (OLD.decided_by, OLD.decided_at)
    THEN
        IF NOT (OLD.status = 'requested' AND NEW.status IN ('approved', 'rejected')) THEN
            RAISE EXCEPTION 'a request is decided once, from requested'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""


def upgrade() -> None:
    _subjects(SUBJECT_TYPES)
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="requested", nullable=False),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(f"status IN ({_in(REQUEST_STATUSES)})", name=op.f(f"ck_{TABLE}_status")),
        sa.CheckConstraint(
            "(decided_by IS NULL) = (decided_at IS NULL) "
            "AND (decided_by IS NULL) = (status = 'requested')",
            name=op.f(f"ck_{TABLE}_decided_together"),
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by", name=op.f(f"ck_{TABLE}_four_eyes")
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], [f"{CASES}.ticket_id"], name=op.f(f"fk_{TABLE}_case_id_{CASES}")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f(f"fk_{TABLE}_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["users.id"], name=op.f(f"fk_{TABLE}_decided_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
    )
    op.create_index(f"ix_{TABLE}_case_id", TABLE, ["case_id"])
    op.create_index(
        f"ux_{TABLE}_one_open",
        TABLE,
        ["case_id"],
        unique=True,
        postgresql_where=sa.text("status = 'requested'"),
    )
    op.execute(GUARD)
    op.execute(
        f"CREATE TRIGGER {TABLE}_guard BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {TABLE}_guard()"
    )
    op.execute(
        f"CREATE POLICY {TABLE}_by_case ON {TABLE} FOR ALL TO app_rw "
        f"USING ({VISIBLE}) WITH CHECK ({VISIBLE})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {TABLE} TO app_rw")


DOWNGRADE_REFUSED = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {TABLE})
       OR EXISTS (SELECT 1 FROM approvals WHERE subject_type = 'insider_start')
    THEN
        RAISE EXCEPTION 'start approvals exist: the downgrade would lose Legal''s decisions';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} NO FORCE ROW LEVEL SECURITY")
    op.execute(DOWNGRADE_REFUSED)
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION IF EXISTS {TABLE}_guard()")
    _subjects(SUBJECT_TYPES_0050)
