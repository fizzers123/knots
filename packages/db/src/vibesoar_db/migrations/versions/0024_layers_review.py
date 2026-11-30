"""LY-040: the security review of Bronze (ADR 0019 sections 3.2 to 3.5, LG5 to LG7) and
of the first promotion of 0023.

Bronze
    - **Evidence is written by the purge alone.** ``bronze_evidence`` is a copy that
      ``bronze_purge()`` (the owner's, ``SECURITY DEFINER``) makes of the rows of linked
      signals; ``app_rw`` loses ``INSERT`` on it and its system-scope policy
      ``bronze_evidence_system`` becomes ``SELECT`` only. A forged "evidence" row of a
      work item is no longer possible for the runtime login.
    - **A seal is dated when it is written, for an hour that has ended**
      (``bronze_seals_check``, ``AFTER INSERT`` so the CHECKs of 0021 keep their own
      answers): ``sealed_at`` is the transaction's ``now()`` (the column default the seal
      task uses) and ``hour + 1 hour <= now()``. A seal pre-placed for the current or a
      future hour, which made the writer skip every item of that hour as
      ``hour_sealed``, is refused for every login, the owner included.
    - **The owner functions that take ``ACCESS EXCLUSIVE`` on ``bronze_events`` give up
      after 2 seconds** (``lock_timeout``): ``bronze_purge`` (``DETACH PARTITION``) and
      ``bronze_ensure_partitions`` (``CREATE TABLE ... PARTITION OF``). Queued behind a
      long reader (``vs-layers verify``, a replay, a shipment) they would make every
      intake ``INSERT`` into Bronze wait behind them (section 3.2: the SOC's path never
      waits for Bronze). They fail with ``lock_not_available`` instead; the daily tasks
      try again on their next run, and the writer's own call is inside the intake's
      savepoint, so it costs one counted Bronze write, never the batch.

The first promotion (hardening 0023)
    - ``ck_connector_activations_switch_names_previous``: a ``promote`` may name no
      previous version only for a connector of :data:`OPTIONAL` (as at this revision);
      every other kind keeps the rule of 0020.
    - ``connector_activations_first_promotion`` (``BEFORE INSERT``): such a row is refused
      when the connector has any earlier activation (a baseline, a promotion, a stop ...).
      Serialised per connector by a transaction-scoped advisory lock, so two first
      promotions cannot both pass. This puts the application's rule
      (``connector_content.lifecycle``) into the schema, for every login including the
      shared ``app_rw``. The CHECK is validated against the existing rows: a row that 0023
      allowed and this rule refuses fails the upgrade, which is what an auditor wants to
      know.

Revision ID: 0024
Revises: 0023 (lakehouse hunts)
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


EVIDENCE_POLICY = "bronze_evidence_system"
SYSTEM = "vibesoar_system_scope()"

SEALS_FUNCTION = "bronze_seals_check"
SEALS_TRIGGER = "bronze_seals_check"
SEALS_FUNCTION_SQL = f"""
CREATE FUNCTION {SEALS_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- now() is the transaction's start: the time the seal task's insert is dated with.
    IF NEW.hour + interval '1 hour' > now() THEN
        RAISE EXCEPTION 'an hour is sealed after it ended' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.sealed_at IS DISTINCT FROM now() THEN
        RAISE EXCEPTION 'a seal is dated when it is written' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$
"""
SEALS_TRIGGER_SQL = (
    f"CREATE TRIGGER {SEALS_TRIGGER} AFTER INSERT ON bronze_seals "
    f"FOR EACH ROW EXECUTE FUNCTION {SEALS_FUNCTION}()"
)

LOCK_TIMEOUT = "2s"
LOCKING = ("bronze_purge(timestamptz, timestamptz)", "bronze_ensure_partitions(date, integer)")
"""The owner functions that take ``ACCESS EXCLUSIVE`` on ``bronze_events``."""


OPTIONAL = ("databricks-lakehouse",)
"""``vibesoar_contracts.connector_content.OPTIONAL_CONNECTORS`` as at this revision. A new
optional connector needs a migration, like a new code connector (0020 ``CODE_CONNECTORS``)."""
OPTIONAL_SQL = ", ".join(f"'{c}'" for c in OPTIONAL)

SWITCH_CHECK = "ck_connector_activations_switch_names_previous"
SWITCH_0020 = "(kind IN ('baseline', 'stop', 'resume')) = (from_version_id IS NULL)"
SWITCH_0023 = f"kind = 'promote' OR {SWITCH_0020}"
SWITCH_0024 = (
    f"(kind = 'promote' AND from_version_id IS NULL AND connector_id IN ({OPTIONAL_SQL})) "
    f"OR {SWITCH_0020}"
)

PROMOTION_FUNCTION = "connector_activations_first_promotion"
PROMOTION_TRIGGER = "connector_activations_first_promotion"
PROMOTION_FUNCTION_SQL = f"""
CREATE FUNCTION {PROMOTION_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.kind <> 'promote' OR NEW.from_version_id IS NOT NULL THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('vibesoar.connector_activations:' || NEW.connector_id));
    IF NEW.connector_id NOT IN ({OPTIONAL_SQL})
       OR EXISTS (SELECT 1 FROM connector_activations a
                  WHERE a.connector_id = NEW.connector_id) THEN
        RAISE EXCEPTION 'only the first switch of an optional connector names no previous version'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""  # noqa: S608 SQL from this revision's constants, never input
PROMOTION_TRIGGER_SQL = (
    f"CREATE TRIGGER {PROMOTION_TRIGGER} BEFORE INSERT ON connector_activations "
    f"FOR EACH ROW EXECUTE FUNCTION {PROMOTION_FUNCTION}()"
)


def _evidence_policy(command: str) -> None:
    op.execute(f"DROP POLICY IF EXISTS {EVIDENCE_POLICY} ON bronze_evidence")
    check = f" WITH CHECK ({SYSTEM})" if command == "ALL" else ""
    op.execute(
        f"CREATE POLICY {EVIDENCE_POLICY} ON bronze_evidence FOR {command} TO app_rw "
        f"USING ({SYSTEM}){check}"
    )


def upgrade() -> None:
    op.execute("REVOKE INSERT ON bronze_evidence FROM app_rw")
    _evidence_policy("SELECT")

    op.execute(SEALS_FUNCTION_SQL)
    op.execute(f"REVOKE ALL ON FUNCTION {SEALS_FUNCTION}() FROM PUBLIC")
    op.execute(SEALS_TRIGGER_SQL)

    for signature in LOCKING:
        op.execute(f"ALTER FUNCTION {signature} SET lock_timeout = '{LOCK_TIMEOUT}'")

    op.drop_constraint(op.f(SWITCH_CHECK), "connector_activations", type_="check")
    op.create_check_constraint(op.f(SWITCH_CHECK), "connector_activations", SWITCH_0024)
    op.execute(PROMOTION_FUNCTION_SQL)
    op.execute(f"REVOKE ALL ON FUNCTION {PROMOTION_FUNCTION}() FROM PUBLIC")
    op.execute(PROMOTION_TRIGGER_SQL)


def downgrade() -> None:
    op.execute(f"DROP TRIGGER IF EXISTS {PROMOTION_TRIGGER} ON connector_activations")
    op.execute(f"DROP FUNCTION IF EXISTS {PROMOTION_FUNCTION}()")
    op.drop_constraint(op.f(SWITCH_CHECK), "connector_activations", type_="check")
    op.create_check_constraint(op.f(SWITCH_CHECK), "connector_activations", SWITCH_0023)

    for signature in LOCKING:
        op.execute(f"ALTER FUNCTION {signature} RESET lock_timeout")

    op.execute(f"DROP TRIGGER IF EXISTS {SEALS_TRIGGER} ON bronze_seals")
    op.execute(f"DROP FUNCTION IF EXISTS {SEALS_FUNCTION}()")

    _evidence_policy("ALL")
    op.execute("GRANT INSERT ON bronze_evidence TO app_rw")
