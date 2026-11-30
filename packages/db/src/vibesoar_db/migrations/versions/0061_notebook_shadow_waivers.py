"""AN-048: the audited waiver of a Bronze notebook version's read shadow (ADR 0018 K7,
amendment of 2026-11-20).

The read shadow runs the candidate on the PROD instance. A version that changes its
endpoint (the instance base URL or the API root) can never fill it: on one endpoint one of
the two versions is always refused. The user decided an audited waiver, four eyes.

``notebook_shadow_waivers``
    A request (the requester, the reason as Markdown) and one decision by another person,
    from ``requested`` to ``approved`` or ``rejected`` once (a trigger), never by the
    requester (a check). A row binds to the version row (``connector_versions``), the
    deployment to TEST (``deployed_at``), the PROD version it was compared with and the
    endpoint pair compared (both SHA-256, which differ: a check; at least one of the API
    root or the instance changed: a check). At most one ``requested`` or ``approved`` row per
    binding (a partial unique index); a new deployment, PROD version or endpoint pair needs
    a new waiver. Never deleted (the trigger refuses it, for the owner too), nothing of the
    request ever changes. Like the other connector life cycle tables (migration 0020) it has
    no row level security: only the notebook routes read it, platform admins and auditors.
    ``SELECT, INSERT`` and ``UPDATE`` of the decision columns for ``app_rw``, ``SELECT`` for
    ``readonly`` (the auditors' exports, as ``connector_shadow_runs``).

Nothing is written. The downgrade fails while a row exists (it would lose the decisions).

Value sets are frozen as at this revision: a migration never imports live enums.

The downgrade drops the table, which takes its trigger, indexes and grants with it.

Revision ID: 0061
Revises: 0060 (renumbered from 0059 at merge: AN-050's 0060 landed first).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "notebook_shadow_waivers"
VERSIONS = "connector_versions"

STATUSES = ("requested", "approved", "rejected")
SHADOW_KINDS = ("read", "request")
DECISION_COLUMNS = ("status", "decided_by", "decided_at", "decision_note")
SHA256 = "^[0-9a-f]{64}$"


def _in(values: Sequence[str]) -> str:
    return ", ".join(f"'{v}'" for v in values)


GUARD = f"""
CREATE FUNCTION {TABLE}_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'shadow waivers are never deleted'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.id, NEW.version_id, NEW.prod_version_id, NEW.deployed_at, NEW.shadow_kind,
        NEW.prod_endpoint_sha256, NEW.candidate_endpoint_sha256, NEW.api_root_changed,
        NEW.instance_changed, NEW.requested_by, NEW.requested_at, NEW.reason)
       IS DISTINCT FROM
       (OLD.id, OLD.version_id, OLD.prod_version_id, OLD.deployed_at, OLD.shadow_kind,
        OLD.prod_endpoint_sha256, OLD.candidate_endpoint_sha256, OLD.api_root_changed,
        OLD.instance_changed, OLD.requested_by, OLD.requested_at, OLD.reason)
    THEN
        RAISE EXCEPTION 'a shadow waiver never changes what it asked'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.status, NEW.decided_by, NEW.decided_at, NEW.decision_note)
       IS DISTINCT FROM (OLD.status, OLD.decided_by, OLD.decided_at, OLD.decision_note)
    THEN
        IF NOT (OLD.status = 'requested' AND NEW.status IN ('approved', 'rejected')) THEN
            RAISE EXCEPTION 'a shadow waiver is decided once, from requested'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    RETURN NEW;
END
$$
"""


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("prod_version_id", sa.Uuid(), nullable=False),
        sa.Column("deployed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("shadow_kind", sa.String(length=16), nullable=False),
        sa.Column("prod_endpoint_sha256", sa.String(length=64), nullable=False),
        sa.Column("candidate_endpoint_sha256", sa.String(length=64), nullable=False),
        sa.Column("api_root_changed", sa.Boolean(), nullable=False),
        sa.Column("instance_changed", sa.Boolean(), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="requested", nullable=False),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), server_default="", nullable=False),
        sa.CheckConstraint(f"status IN ({_in(STATUSES)})", name=op.f(f"ck_{TABLE}_status")),
        sa.CheckConstraint(
            f"shadow_kind IN ({_in(SHADOW_KINDS)})", name=op.f(f"ck_{TABLE}_shadow_kind")
        ),
        sa.CheckConstraint(
            f"prod_endpoint_sha256 ~ '{SHA256}' AND candidate_endpoint_sha256 ~ '{SHA256}'",
            name=op.f(f"ck_{TABLE}_endpoint_hex"),
        ),
        sa.CheckConstraint(
            "prod_endpoint_sha256 <> candidate_endpoint_sha256 "
            "AND (api_root_changed OR instance_changed)",
            name=op.f(f"ck_{TABLE}_endpoint_changed"),
        ),
        sa.CheckConstraint(
            "version_id <> prod_version_id", name=op.f(f"ck_{TABLE}_against_another_version")
        ),
        sa.CheckConstraint(
            "char_length(reason) BETWEEN 20 AND 2000 AND char_length(decision_note) <= 2000",
            name=op.f(f"ck_{TABLE}_text_length"),
        ),
        sa.CheckConstraint(
            "(decided_by IS NULL) = (decided_at IS NULL) "
            "AND (decided_by IS NULL) = (status = 'requested') "
            "AND (status = 'requested' OR char_length(decision_note) >= 20)",
            name=op.f(f"ck_{TABLE}_decided_together"),
        ),
        sa.CheckConstraint(
            "decided_by IS NULL OR decided_by <> requested_by", name=op.f(f"ck_{TABLE}_four_eyes")
        ),
        sa.ForeignKeyConstraint(
            ["version_id"], [f"{VERSIONS}.id"], name=op.f(f"fk_{TABLE}_version_id_{VERSIONS}")
        ),
        sa.ForeignKeyConstraint(
            ["prod_version_id"],
            [f"{VERSIONS}.id"],
            name=op.f(f"fk_{TABLE}_prod_version_id_{VERSIONS}"),
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"], ["users.id"], name=op.f(f"fk_{TABLE}_requested_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["users.id"], name=op.f(f"fk_{TABLE}_decided_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{TABLE}")),
    )
    op.create_index(f"ix_{TABLE}_version_id", TABLE, ["version_id", "requested_at"])
    op.create_index(
        f"ux_{TABLE}_one_open",
        TABLE,
        [
            "version_id",
            "deployed_at",
            "prod_version_id",
            "prod_endpoint_sha256",
            "candidate_endpoint_sha256",
        ],
        unique=True,
        postgresql_where=sa.text("status IN ('requested', 'approved')"),
    )
    op.execute(GUARD)
    op.execute(
        f"CREATE TRIGGER {TABLE}_guard BEFORE UPDATE OR DELETE ON {TABLE} "
        f"FOR EACH ROW EXECUTE FUNCTION {TABLE}_guard()"
    )
    op.execute(f"REVOKE ALL ON {TABLE} FROM PUBLIC, app_rw, readonly")
    op.execute(f"GRANT SELECT, INSERT ON {TABLE} TO app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(DECISION_COLUMNS)}) ON {TABLE} TO app_rw")
    op.execute(f"GRANT SELECT ON {TABLE} TO readonly")


DOWNGRADE_REFUSED = f"""
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {TABLE}) THEN
        RAISE EXCEPTION 'shadow waivers exist: the downgrade would lose their decisions';
    END IF;
END
$$
"""  # noqa: S608 - constants


def downgrade() -> None:
    op.execute(DOWNGRADE_REFUSED)
    op.drop_table(TABLE)
    op.execute(f"DROP FUNCTION IF EXISTS {TABLE}_guard()")
