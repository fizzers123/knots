"""AN-022: the records of an insider risk case (ADR 0029 IR1, IR2, IR6, IRG6).

0050 made the subject link (``insider_case_subjects``) and the reveals. A case also needs
what the API decides with and the retention sweep deletes, so it has rows of its own:

``insider_cases`` (one per ``insider_case`` ticket)
    The trigger as recorded at opening (kind, reference, summary, and for a ticket trigger
    the linked incident: a link, never the parent), the subject's legal entity (IRG8), the
    opener and the opening, the review date, the outcome, the SHA-256 of the ``insider``
    version that opened it, and ``deleted_at`` once the retention sweep deleted it (IR6).
    The trigger never changes (IR2); a closed case's outcome is recorded once; after the
    deletion only the stub, the trigger kind and the approvals stay, so the reference, the
    summary and the outcome's texts become ``NULL`` then, and only then (a trigger).

``insider_collections`` (IRG6) and ``insider_extensions`` (IR6)
    A request and Legal's one decision, never by the requester (a check), from
    ``requested`` to ``approved`` or ``rejected`` once (a trigger). Their steps are
    ``approvals`` rows of subject ``insider_collection`` and ``insider_extension``. The
    reason becomes ``NULL`` when the case is deleted, and only then.

``insider_case_forget_evidence(case)`` (``SECURITY DEFINER``, ``app_rw`` only)
    The retention sweep's deletion of the case's Bronze evidence copies, which ``app_rw``
    may not delete: refused while a legal hold holds the case and before its outcome is
    recorded (the sweep checks the due date, IR6).

None is ever deleted (the triggers refuse it, for the owner too). Forced row level
security on all three: a row is visible when its case's ticket is (as ``insider_reveals``,
0050); ``SELECT, INSERT, UPDATE`` for ``app_rw``, nothing for ``readonly``. Free text is
plain (one line, no control characters), as the contracts' ``PlainLine`` and
``Justification``.

Nothing is written. The downgrade drops the tables and their functions; it fails while a
row exists (an insider case's ``tickets`` row would lose its records).

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops each table, which takes its policy, trigger, indexes and grants with it.

Revision ID: 0056
Revises: 0055 (AN-038; 0053 on the branch until AN-013 and AN-038 merged).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.schema import SchemaItem

revision: str = "0056"
down_revision: str | None = "0055"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CASES = "insider_cases"
COLLECTIONS = "insider_collections"
EXTENSIONS = "insider_extensions"
TABLES = (CASES, COLLECTIONS, EXTENSIONS)

TRIGGER_KINDS = (
    "dlp_incident",
    "security_incident",
    "hr_referral",
    "whistleblowing_report",
    "legal_request",
)
OUTCOMES = ("no_finding", "referred_hr", "referred_legal")
REQUEST_STATUSES = ("requested", "approved", "rejected")
PLAIN = "!~ '[\\x01-\\x1f\\x7f-\\x9f]'"
REFERENCE = "char_length({c}) BETWEEN 1 AND 200 AND {c} " + PLAIN
REASON = "char_length({c}) BETWEEN 20 AND 2000 AND {c} = btrim({c}) AND {c} " + PLAIN
VISIBLE = "EXISTS (SELECT 1 FROM tickets t WHERE t.id = {table}.{column})"


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _null_or(expression: str, column: str) -> str:
    return f"{column} IS NULL OR ({expression.format(c=column)})"


CASE_GUARD = f"""
CREATE FUNCTION {CASES}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'insider case records are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.ticket_id, NEW.trigger_kind, NEW.trigger_ticket_id, NEW.legal_entity_id,
        NEW.opened_by, NEW.opened_at, NEW.config_sha256)
       IS DISTINCT FROM
       (OLD.ticket_id, OLD.trigger_kind, OLD.trigger_ticket_id, OLD.legal_entity_id,
        OLD.opened_by, OLD.opened_at, OLD.config_sha256)
    THEN
        RAISE EXCEPTION 'the trigger and the opening of an insider case never change'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.deleted_at IS NOT NULL THEN
        RAISE EXCEPTION 'a deleted insider case never changes again'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.deleted_at IS NOT NULL THEN
        -- The deletion (IR6): only the texts go, nothing else changes.
        IF OLD.outcome_kind IS NULL
           OR NEW.trigger_reference IS NOT NULL OR NEW.trigger_summary IS NOT NULL
           OR NEW.outcome_reference IS NOT NULL OR NEW.outcome_rationale IS NOT NULL
           OR NEW.receiving_reference IS NOT NULL
           OR (NEW.review_at, NEW.outcome_kind, NEW.outcome_recorded_by,
               NEW.outcome_recorded_at, NEW.receiving_recorded_on)
              IS DISTINCT FROM
              (OLD.review_at, OLD.outcome_kind, OLD.outcome_recorded_by,
               OLD.outcome_recorded_at, OLD.receiving_recorded_on)
        THEN
            RAISE EXCEPTION 'a deletion erases the texts of a closed case and nothing else'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.trigger_reference, NEW.trigger_summary)
       IS DISTINCT FROM (OLD.trigger_reference, OLD.trigger_summary)
    THEN
        RAISE EXCEPTION 'the trigger of an insider case never changes'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.outcome_kind IS NOT NULL THEN
        IF (NEW.review_at, NEW.outcome_kind, NEW.outcome_reference, NEW.outcome_rationale,
            NEW.outcome_recorded_by, NEW.outcome_recorded_at)
           IS DISTINCT FROM
           (OLD.review_at, OLD.outcome_kind, OLD.outcome_reference, OLD.outcome_rationale,
            OLD.outcome_recorded_by, OLD.outcome_recorded_at)
           OR (OLD.receiving_reference IS NOT NULL
               AND (NEW.receiving_reference, NEW.receiving_recorded_on)
                   IS DISTINCT FROM (OLD.receiving_reference, OLD.receiving_recorded_on))
        THEN
            RAISE EXCEPTION 'an outcome is recorded once, the receiving outcome once more'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    ELSIF NEW.review_at < OLD.review_at THEN
        RAISE EXCEPTION 'a review date only moves later'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$
"""

REQUEST_GUARD = """
CREATE FUNCTION {table}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'insider case requests are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF ({fixed_new}) IS DISTINCT FROM ({fixed_old}) THEN
        RAISE EXCEPTION 'an insider case request never changes what it asked'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.reason IS DISTINCT FROM OLD.reason THEN
        IF NEW.reason IS NOT NULL OR NOT EXISTS (
            SELECT 1 FROM insider_cases c
            WHERE c.ticket_id = NEW.case_id AND c.deleted_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'a reason is erased with its deleted case, never changed'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status
       OR (NEW.decided_by, NEW.decided_at{extra_new})
          IS DISTINCT FROM (OLD.decided_by, OLD.decided_at{extra_old})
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


def _cases() -> None:
    op.create_table(
        CASES,
        sa.Column("ticket_id", sa.String(length=32), nullable=False),
        sa.Column("trigger_kind", sa.String(length=32), nullable=False),
        sa.Column("trigger_reference", sa.String(length=200), nullable=True),
        sa.Column("trigger_summary", sa.String(length=2000), nullable=True),
        sa.Column("trigger_ticket_id", sa.String(length=32), nullable=True),
        sa.Column("legal_entity_id", sa.String(length=64), nullable=False),
        sa.Column("opened_by", sa.String(length=64), nullable=False),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("review_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("config_sha256", sa.String(length=64), nullable=False),
        sa.Column("outcome_kind", sa.String(length=20), nullable=True),
        sa.Column("outcome_reference", sa.String(length=200), nullable=True),
        sa.Column("outcome_rationale", sa.String(length=2000), nullable=True),
        sa.Column("outcome_recorded_by", sa.String(length=64), nullable=True),
        sa.Column("outcome_recorded_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("receiving_reference", sa.String(length=200), nullable=True),
        sa.Column("receiving_recorded_on", sa.Date(), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("ticket_id ~ '^SEC-ITP-[0-9]{4,9}$'", name=op.f(f"ck_{CASES}_a_case")),
        sa.CheckConstraint(
            f"trigger_kind IN ({_in(TRIGGER_KINDS)})", name=op.f(f"ck_{CASES}_trigger_kind")
        ),
        sa.CheckConstraint(
            "(trigger_ticket_id IS NOT NULL) = "
            "(trigger_kind IN ('dlp_incident', 'security_incident'))",
            name=op.f(f"ck_{CASES}_ticket_trigger"),
        ),
        sa.CheckConstraint(
            "trigger_ticket_id IS NULL OR trigger_ticket_id ~ '^SEC-INC-[0-9]{4,9}$'",
            name=op.f(f"ck_{CASES}_trigger_an_incident"),
        ),
        sa.CheckConstraint(
            "(trigger_reference IS NULL) = (deleted_at IS NOT NULL) "
            "AND (trigger_summary IS NULL) = (deleted_at IS NOT NULL)",
            name=op.f(f"ck_{CASES}_trigger_until_deleted"),
        ),
        sa.CheckConstraint(
            _null_or(REFERENCE, "trigger_reference")
            + " AND ("
            + _null_or(REASON, "trigger_summary")
            + ")",
            name=op.f(f"ck_{CASES}_trigger_plain"),
        ),
        sa.CheckConstraint(
            "legal_entity_id ~ '^[a-z][a-z0-9-]{0,63}$'",
            name=op.f(f"ck_{CASES}_legal_entity_slug"),
        ),
        sa.CheckConstraint("review_at > opened_at", name=op.f(f"ck_{CASES}_review_after")),
        sa.CheckConstraint(
            "config_sha256 ~ '^[0-9a-f]{64}$'", name=op.f(f"ck_{CASES}_config_sha256")
        ),
        sa.CheckConstraint(
            f"outcome_kind IS NULL OR outcome_kind IN ({_in(OUTCOMES)})",
            name=op.f(f"ck_{CASES}_outcome_kind"),
        ),
        sa.CheckConstraint(
            "(outcome_kind IS NULL) = (outcome_recorded_by IS NULL) "
            "AND (outcome_kind IS NULL) = (outcome_recorded_at IS NULL)",
            name=op.f(f"ck_{CASES}_outcome_recorded"),
        ),
        sa.CheckConstraint(
            "deleted_at IS NOT NULL OR outcome_kind IS NULL "
            "OR (outcome_kind = 'no_finding' AND outcome_rationale IS NOT NULL "
            "    AND outcome_reference IS NULL AND receiving_reference IS NULL "
            "    AND receiving_recorded_on IS NULL) "
            "OR (outcome_kind <> 'no_finding' AND outcome_reference IS NOT NULL "
            "    AND outcome_rationale IS NULL "
            "    AND (receiving_reference IS NULL) = (receiving_recorded_on IS NULL))",
            name=op.f(f"ck_{CASES}_outcome_shape"),
        ),
        sa.CheckConstraint(
            _null_or(REFERENCE, "outcome_reference")
            + " AND ("
            + _null_or(REASON, "outcome_rationale")
            + ") AND ("
            + _null_or(REFERENCE, "receiving_reference")
            + ")",
            name=op.f(f"ck_{CASES}_outcome_plain"),
        ),
        sa.CheckConstraint(
            "deleted_at IS NULL OR outcome_kind IS NOT NULL",
            name=op.f(f"ck_{CASES}_deleted_when_closed"),
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], name=op.f(f"fk_{CASES}_ticket_id_tickets")
        ),
        sa.ForeignKeyConstraint(
            ["trigger_ticket_id"],
            ["tickets.id"],
            name=op.f(f"fk_{CASES}_trigger_ticket_id_tickets"),
        ),
        sa.ForeignKeyConstraint(
            ["opened_by"], ["users.id"], name=op.f(f"fk_{CASES}_opened_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["outcome_recorded_by"],
            ["users.id"],
            name=op.f(f"fk_{CASES}_outcome_recorded_by_users"),
        ),
        sa.PrimaryKeyConstraint("ticket_id", name=op.f(f"pk_{CASES}")),
    )
    op.create_index(f"ix_{CASES}_trigger_ticket_id", CASES, ["trigger_ticket_id"])
    op.execute(CASE_GUARD)
    op.execute(
        f"CREATE TRIGGER {CASES}_guard BEFORE UPDATE OR DELETE ON {CASES} "
        f"FOR EACH ROW EXECUTE FUNCTION {CASES}_guard()"
    )


def _request_columns() -> list[SchemaItem]:
    return [
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("case_id", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=2000), nullable=True),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="requested", nullable=False),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
    ]


def _request_checks(table: str) -> list[SchemaItem]:
    return [
        sa.CheckConstraint(_null_or(REASON, "reason"), name=op.f(f"ck_{table}_reason_plain")),
        sa.CheckConstraint(f"status IN ({_in(REQUEST_STATUSES)})", name=op.f(f"ck_{table}_status")),
        sa.CheckConstraint(
            "(decided_by IS NULL) = (decided_at IS NULL) "
            "AND (decided_by IS NULL) = (status = 'requested')",
            name=op.f(f"ck_{table}_decided_together"),
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by", name=op.f(f"ck_{table}_four_eyes")
        ),
    ]


def _request_keys(table: str) -> list[SchemaItem]:
    return [
        sa.ForeignKeyConstraint(
            ["case_id"], [f"{CASES}.ticket_id"], name=op.f(f"fk_{table}_case_id_{CASES}")
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f(f"fk_{table}_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["users.id"], name=op.f(f"fk_{table}_decided_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
    ]


def _collections() -> None:
    op.create_table(
        COLLECTIONS,
        *_request_columns(),
        sa.Column("sources", sa.ARRAY(sa.String(length=64)), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        *_request_checks(COLLECTIONS),
        sa.CheckConstraint(
            "cardinality(sources) BETWEEN 1 AND 10", name=op.f(f"ck_{COLLECTIONS}_sources")
        ),
        sa.CheckConstraint(
            "window_end > window_start AND window_end <= requested_at",
            name=op.f(f"ck_{COLLECTIONS}_past_window"),
        ),
        *_request_keys(COLLECTIONS),
    )
    op.create_index(f"ix_{COLLECTIONS}_case_id", COLLECTIONS, ["case_id"])
    op.execute(
        REQUEST_GUARD.format(
            table=COLLECTIONS,
            fixed_new="NEW.id, NEW.case_id, NEW.requested_by, NEW.requested_at, NEW.sources, "
            "NEW.window_start, NEW.window_end",
            fixed_old="OLD.id, OLD.case_id, OLD.requested_by, OLD.requested_at, OLD.sources, "
            "OLD.window_start, OLD.window_end",
            extra_new="",
            extra_old="",
        )
    )


def _extensions() -> None:
    op.create_table(
        EXTENSIONS,
        *_request_columns(),
        sa.Column("days", sa.Integer(), nullable=False),
        sa.Column("review_at", sa.DateTime(timezone=True), nullable=True),
        *_request_checks(EXTENSIONS),
        sa.CheckConstraint("days BETWEEN 1 AND 90", name=op.f(f"ck_{EXTENSIONS}_days")),
        sa.CheckConstraint(
            "(review_at IS NOT NULL) = (status = 'approved')",
            name=op.f(f"ck_{EXTENSIONS}_review_when_approved"),
        ),
        *_request_keys(EXTENSIONS),
    )
    op.create_index(f"ix_{EXTENSIONS}_case_id", EXTENSIONS, ["case_id"])
    op.execute(
        REQUEST_GUARD.format(
            table=EXTENSIONS,
            fixed_new="NEW.id, NEW.case_id, NEW.requested_by, NEW.requested_at, NEW.days",
            fixed_old="OLD.id, OLD.case_id, OLD.requested_by, OLD.requested_at, OLD.days",
            extra_new=", NEW.review_at",
            extra_old=", OLD.review_at",
        )
    )


def _secure(table: str, column: str) -> None:
    visible = VISIBLE.format(table=table, column=column)
    op.execute(
        f"CREATE POLICY {table}_by_case ON {table} FOR ALL TO app_rw "
        f"USING ({visible}) WITH CHECK ({visible})"
    )
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON {table} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {table} TO app_rw")


OWNER = "vibesoar_owner"
OWNER_SETTING = "vibesoar.insider_subjects"
OWNER_ON = f"coalesce(current_setting('{OWNER_SETTING}', true), '') = 'on'"
FORGET_SIGNATURE = "insider_case_forget_evidence(text)"
FORGET = f"""
CREATE FUNCTION insider_case_forget_evidence(p_case_id text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_closed boolean;
    v_count bigint;
BEGIN
    IF legal_hold_active('ticket', p_case_id) THEN
        RAISE EXCEPTION 'legal_hold' USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM set_config('{OWNER_SETTING}', 'on', true);
    SELECT c.outcome_kind IS NOT NULL AND c.deleted_at IS NULL INTO v_closed
    FROM {CASES} c WHERE c.ticket_id = p_case_id;
    PERFORM set_config('{OWNER_SETTING}', '', true);
    IF v_closed IS NOT TRUE THEN
        RAISE EXCEPTION 'only a case with its outcome loses its evidence copies'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM set_config('vibesoar.bronze_owner', 'on', true);
    DELETE FROM bronze_evidence WHERE ticket_id = p_case_id;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    PERFORM set_config('vibesoar.bronze_owner', '', true);
    RETURN v_count;
END
$$
"""  # noqa: S608 - constants
"""The retention sweep (IR6): the case's Bronze evidence copies (``bronze_evidence`` is
insert-only for ``app_rw``), never while a hold holds the case, only once its outcome is
recorded; the sweep checks the date. The ``bronze_evidence`` delete guard (0053) refuses a
held row anyway."""


def upgrade() -> None:
    _cases()
    _collections()
    _extensions()
    op.execute(
        f"CREATE TRIGGER {COLLECTIONS}_guard BEFORE UPDATE OR DELETE ON {COLLECTIONS} "
        f"FOR EACH ROW EXECUTE FUNCTION {COLLECTIONS}_guard()"
    )
    op.execute(
        f"CREATE TRIGGER {EXTENSIONS}_guard BEFORE UPDATE OR DELETE ON {EXTENSIONS} "
        f"FOR EACH ROW EXECUTE FUNCTION {EXTENSIONS}_guard()"
    )
    _secure(CASES, "ticket_id")
    _secure(COLLECTIONS, "case_id")
    _secure(EXTENSIONS, "case_id")
    op.execute(f"CREATE POLICY {CASES}_owner ON {CASES} FOR SELECT TO {OWNER} USING ({OWNER_ON})")
    op.execute(FORGET)
    op.execute(f"REVOKE ALL ON FUNCTION {FORGET_SIGNATURE} FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION {FORGET_SIGNATURE} TO app_rw")


DOWNGRADE_REFUSED = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {CASES}) THEN
        RAISE EXCEPTION 'insider case records exist: the downgrade would lose them';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(DOWNGRADE_REFUSED)
    op.execute(f"DROP FUNCTION IF EXISTS {FORGET_SIGNATURE}")
    for table in reversed(TABLES):
        op.drop_table(table)
        op.execute(f"DROP FUNCTION IF EXISTS {table}_guard()")
