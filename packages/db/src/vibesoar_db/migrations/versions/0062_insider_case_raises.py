"""AN-054: a trigger raised to ``cid`` raises its insider case (ADR 0029 IR1).

AN-047 checked the floor (a case never below its trigger) only at the opening. A case now
follows its trigger incident when that incident rises, in the same transaction, and a
person who works the case can raise it with a note. This is the record of each raise.

``insider_case_raises``
    One row per raise: the case, the source (``trigger``: its trigger incident rose, KNOTS
    raised the case; ``investigator``: a person raised it), both levels (only upward, by
    ``classification_rank``), the trigger incident (source ``trigger`` only), the person
    (source ``investigator`` only), the time and the investigator's note (stored
    pseudonymised; a trigger's raise has none).

    **Append-only** (``insider_case_raises_guard``, for every login, the owner too): never
    deleted; nothing of a row changes except its note, and the note only becomes ``NULL``,
    only once its case is deleted by the retention sweep (``insider_cases.deleted_at``), and
    never while a legal hold holds the case (``legal_hold_active('ticket', case)``, AN-024).
    An investigator's raise is inserted with its note.

    Forced row level security: a row is visible when its case's ticket is (as 0056 and
    0057). ``SELECT, INSERT`` for ``app_rw`` and ``UPDATE`` of ``note`` alone (the
    retention sweep's erasure); nothing for ``readonly``.

Nothing is written. The downgrade fails while a row exists (it would lose the record of
why a case is classified as it is).

Value sets are frozen as at this revision: a migration never imports live enums.

On downgrade the owner sees the rows only without FORCE (no owner policy); a refusal rolls
it back. The downgrade drops the table, which takes its policy, trigger, index and grants
with it.

Revision ID: 0062
Revises: 0061 (AN-048; renumbered at merge if another 0062 lands first).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "insider_case_raises"
CASES = "insider_cases"

SOURCES = ("trigger", "investigator")
LEVELS = ("internal", "confidential", "cid")
PLAIN = "!~ '[\\x01-\\x1f\\x7f-\\x9f]'"
NOTE = (
    "note IS NULL OR (char_length(note) BETWEEN 20 AND 2000 AND note = btrim(note) "
    f"AND note {PLAIN})"
)
VISIBLE = f"EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TABLE}.case_id)"  # noqa: S608 - constants


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


GUARD = f"""
CREATE FUNCTION {TABLE}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'a raise of an insider case is never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.source = 'investigator' AND NEW.note IS NULL THEN
            RAISE EXCEPTION 'an investigator raises a case with a note'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.id, NEW.case_id, NEW.source, NEW.from_classification, NEW.to_classification,
        NEW.trigger_ticket_id, NEW.raised_by, NEW.raised_at)
       IS DISTINCT FROM
       (OLD.id, OLD.case_id, OLD.source, OLD.from_classification, OLD.to_classification,
        OLD.trigger_ticket_id, OLD.raised_by, OLD.raised_at)
    THEN
        RAISE EXCEPTION 'a raise of an insider case never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.note IS DISTINCT FROM OLD.note THEN
        IF NEW.note IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM {CASES} c
            WHERE c.ticket_id = NEW.case_id AND c.deleted_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'a note is erased with its deleted case, never changed'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF legal_hold_active('ticket', NEW.case_id) THEN
            RAISE EXCEPTION 'legal_hold: a held case keeps its notes'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""  # noqa: S608 - constants


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("from_classification", sa.String(length=16), nullable=False),
        sa.Column("to_classification", sa.String(length=16), nullable=False),
        sa.Column("trigger_ticket_id", sa.String(length=32), nullable=True),
        sa.Column("raised_by", sa.String(length=64), nullable=True),
        sa.Column("raised_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note", sa.String(length=2000), nullable=True),
        sa.CheckConstraint(f"source IN ({_in(SOURCES)})", name=op.f(f"ck_{TABLE}_source")),
        sa.CheckConstraint(
            f"from_classification IN ({_in(LEVELS)}) AND to_classification IN ({_in(LEVELS)})",
            name=op.f(f"ck_{TABLE}_levels"),
        ),
        sa.CheckConstraint(
            "classification_rank(to_classification) > classification_rank(from_classification)",
            name=op.f(f"ck_{TABLE}_upward"),
        ),
        sa.CheckConstraint(
            "(source = 'trigger' AND trigger_ticket_id IS NOT NULL AND raised_by IS NULL "
            "AND note IS NULL) "
            "OR (source = 'investigator' AND trigger_ticket_id IS NULL AND raised_by IS NOT NULL)",
            name=op.f(f"ck_{TABLE}_source_shape"),
        ),
        sa.CheckConstraint(NOTE, name=op.f(f"ck_{TABLE}_note_plain")),
        sa.ForeignKeyConstraint(
            ["case_id"], [f"{CASES}.ticket_id"], name=op.f(f"fk_{TABLE}_case_id_{CASES}")
        ),
        sa.ForeignKeyConstraint(
            ["trigger_ticket_id"],
            ["tickets.id"],
            name=op.f(f"fk_{TABLE}_trigger_ticket_id_tickets"),
        ),
        sa.ForeignKeyConstraint(
            ["raised_by"], ["users.id"], name=op.f(f"fk_{TABLE}_raised_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
    )
    op.create_index(f"ix_{TABLE}_case_id", TABLE, ["case_id"])
    op.execute(GUARD)
    op.execute(
        f"CREATE TRIGGER {TABLE}_guard BEFORE INSERT OR UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {TABLE}_guard()"
    )
    op.execute(
        f"CREATE POLICY {TABLE}_by_case ON {TABLE} FOR ALL TO app_rw "
        f"USING ({VISIBLE}) WITH CHECK ({VISIBLE})"
    )
    op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")
    op.execute(f"GRANT UPDATE (note) ON {TABLE} TO app_rw")


DOWNGRADE_REFUSED = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {TABLE}) THEN
        RAISE EXCEPTION 'raises of insider cases exist: the downgrade would lose the record';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(f"ALTER TABLE {TABLE} NO FORCE ROW LEVEL SECURITY")
    op.execute(DOWNGRADE_REFUSED)
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION IF EXISTS {TABLE}_guard()")
