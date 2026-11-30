"""Canary integrity (security review LR-1, LR-5, LR-12): a real item is never test data.

Canary registration (LR-1)
    ``canary_runs.registered_signal_ids``: the signal ids a canary run will produce,
    stored **before** it injects its events; ``canary_runs.canary_entity_ids``: the
    canary entities its definition declares (``definitions.yaml``). ``app_rw`` inserts
    them with the run and can never update them (the column grants of 0014 stay as they
    are). GIN index for the intake's lookup.

Possible tampering (LR-1)
    ``signals.integrity_reason``: ``canary_impersonation`` for a signal that looks like a
    canary without a canary run that registered it. Such a signal is real; a testing
    signal never carries a reason.

``signals.testing`` needs its registration (LR-12, defence in depth)
    A trigger refuses ``testing = true`` unless a canary run registered that signal id
    and every entity the signal names is one of that run's canary entities (the rule of
    ``vibesoar_policy.testing.classify_signal``). Roles that bypass row level security
    (superusers, ``BYPASSRLS``) are exempt, as they are from every policy.

``knots-canary`` holds test items only (LR-5)
    A deferred constraint trigger: at commit, every work item of the system team
    ``knots-canary`` carries the system tag ``testing``. It fires when a ticket is
    inserted into or moved to the team, and when ``testing`` is removed from a ticket.
    Moving a real incident into the team therefore fails at commit, whichever code path
    tried it.

Revision ID: 0015
Revises: 0014
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CANARY_TEAM = "knots-canary"
TESTING_TAG = "testing"
INTEGRITY_REASONS = ("canary_impersonation",)

SIGNALS_TESTING_REGISTERED = """
CREATE FUNCTION signals_testing_registered() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT NEW.testing THEN
        RETURN NEW;
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
    ) THEN
        RETURN NEW;
    END IF;
    IF NEW.integrity_reason IS NOT NULL OR jsonb_array_length(NEW.entity_refs) = 0
       OR NOT EXISTS (
        SELECT 1 FROM canary_runs r
        WHERE r.registered_signal_ids @> ARRAY[NEW.id::text]::varchar[]
          AND NOT EXISTS (
              SELECT 1 FROM jsonb_array_elements_text(NEW.entity_refs) AS e(ref)
              WHERE e.ref <> ALL (r.canary_entity_ids)
          )
    ) THEN
        RAISE EXCEPTION 'a testing signal needs the canary run that registered it'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

CANARY_ITEMS_ARE_TESTING = """
CREATE FUNCTION knots_canary_items_are_testing() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    item text;
    team text;
BEGIN
    IF TG_TABLE_NAME = 'tickets' THEN
        item := NEW.id;
    ELSE
        item := OLD.ticket_id;
    END IF;
    SELECT t.assignment_group_id INTO team FROM tickets t WHERE t.id = item;
    IF NOT FOUND THEN
        IF TG_TABLE_NAME <> 'tickets' THEN
            RETURN NULL;  -- the ticket is gone (its tags went with it)
        END IF;
        team := NEW.assignment_group_id;
    END IF;
    IF team = 'knots-canary' AND NOT EXISTS (
        SELECT 1 FROM ticket_tags g WHERE g.ticket_id = item AND g.tag_id = 'testing'
    ) THEN
        RAISE EXCEPTION 'a work item of knots-canary carries the testing tag'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$
"""


def upgrade() -> None:
    op.add_column(
        "canary_runs",
        sa.Column(
            "registered_signal_ids",
            sa.ARRAY(sa.String(length=36)),
            server_default=sa.text("'{}'"),
            nullable=False,
            comment="Signal ids the run registered before injecting (migration 0015, LR-1); "
            "never updated by app_rw.",
        ),
    )
    op.add_column(
        "canary_runs",
        sa.Column(
            "canary_entity_ids",
            sa.ARRAY(sa.String(length=256)),
            server_default=sa.text("'{}'"),
            nullable=False,
            comment="The canary entities the run's definition declares (definitions.yaml).",
        ),
    )
    op.create_check_constraint(
        op.f("ck_canary_runs_registration_bounded"),
        "canary_runs",
        "cardinality(registered_signal_ids) <= 20 AND cardinality(canary_entity_ids) <= 100",
    )
    op.create_index(
        "ix_canary_runs_registered_signal_ids",
        "canary_runs",
        ["registered_signal_ids"],
        postgresql_using="gin",
    )

    op.add_column(
        "signals",
        sa.Column(
            "integrity_reason",
            sa.String(length=40),
            nullable=True,
            comment="Possible tampering (migration 0015): canary_impersonation, a real signal "
            "that looks like a canary without a canary run that registered it.",
        ),
    )
    reasons = ", ".join(f"'{r}'" for r in INTEGRITY_REASONS)
    op.create_check_constraint(
        op.f("ck_signals_integrity_reason_known"),
        "signals",
        f"integrity_reason IS NULL OR integrity_reason IN ({reasons})",
    )
    op.create_check_constraint(
        op.f("ck_signals_testing_is_clean"),
        "signals",
        "NOT (testing AND integrity_reason IS NOT NULL)",
    )
    op.execute(SIGNALS_TESTING_REGISTERED)
    op.execute(
        "CREATE TRIGGER signals_testing_registered "
        "BEFORE INSERT OR UPDATE OF testing, entity_refs, integrity_reason ON signals "
        "FOR EACH ROW EXECUTE FUNCTION signals_testing_registered()"
    )

    op.execute(CANARY_ITEMS_ARE_TESTING)
    op.execute(
        "CREATE CONSTRAINT TRIGGER tickets_knots_canary_testing "
        "AFTER INSERT OR UPDATE OF assignment_group_id ON tickets "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        f"WHEN (NEW.assignment_group_id = '{CANARY_TEAM}') "
        "EXECUTE FUNCTION knots_canary_items_are_testing()"
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER ticket_tags_knots_canary_testing "
        "AFTER DELETE ON ticket_tags "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        f"WHEN (OLD.tag_id = '{TESTING_TAG}') "
        "EXECUTE FUNCTION knots_canary_items_are_testing()"
    )
    for function in ("signals_testing_registered()", "knots_canary_items_are_testing()"):
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS ticket_tags_knots_canary_testing ON ticket_tags")
    op.execute("DROP TRIGGER IF EXISTS tickets_knots_canary_testing ON tickets")
    op.execute("DROP FUNCTION IF EXISTS knots_canary_items_are_testing()")
    op.execute("DROP TRIGGER IF EXISTS signals_testing_registered ON signals")
    op.execute("DROP FUNCTION IF EXISTS signals_testing_registered()")
    op.drop_constraint(op.f("ck_signals_testing_is_clean"), "signals", type_="check")
    op.drop_constraint(op.f("ck_signals_integrity_reason_known"), "signals", type_="check")
    op.drop_column("signals", "integrity_reason")
    op.drop_index("ix_canary_runs_registered_signal_ids", table_name="canary_runs")
    op.drop_constraint(op.f("ck_canary_runs_registration_bounded"), "canary_runs", type_="check")
    op.drop_column("canary_runs", "canary_entity_ids")
    op.drop_column("canary_runs", "registered_signal_ids")
