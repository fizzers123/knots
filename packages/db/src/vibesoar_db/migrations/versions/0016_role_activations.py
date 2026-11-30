"""Role activation (LV-040): ``role_activations`` and ``users.roles_synced_at``.

One row per activation of an eligible role in a KNOTS session: the default role opened at
sign-in (``reason = 'default'``) and every role the person activated with a justification
(``reason = 'requested'``). Ids, roles and times only; the justification is checked for
client data by the API before it is stored and is never put into an event.

Integrity (NFR-06)
    ``app_rw`` inserts and reads rows, and may update only ``ended_at`` and
    ``end_reason``; it can never delete or truncate. A trigger refuses any update that
    changes another column, reopens or re-closes a row, or closes it before it started,
    whoever runs it. At most one open row per session and role (partial unique index),
    so a duplicate activation from a parallel request fails in the database.

    The time box is held in the database too (review RR-7): at most 8 hours; a row is
    inserted open and never starts in the future (insert trigger); it is never closed
    after its expiry or in the future (update trigger), and ``expired`` means closed
    exactly at the expiry. One minute of clock skew between API and database is allowed.

``users.roles_synced_at`` (review RR-3)
    When ``users.roles`` was last set from a validated ID token (sign-in, step-up or
    refresh). ``NULL``: the directory or the demo seed wrote the roles, never the IdP.

No row level security: the API scopes every read to the caller (an active auditor reads
all), and the table holds no business data.

Value sets are frozen as at this revision: a migration never imports live enums.

Revision ID: 0016
Revises: 0015
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLES = (
    "analyst_l1",
    "analyst_l2",
    "incident_responder",
    "approver",
    "auditor",
    "platform_admin",
    "employee",
    "soc_lead",
)
REASONS = ("default", "requested")
END_REASONS = ("deactivated", "expired", "session_ended", "ineligible")
CLOSABLE = ("ended_at", "end_reason")

ONLY_CLOSE = """
CREATE FUNCTION role_activations_only_close() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.ended_at IS NOT NULL THEN
        RAISE EXCEPTION 'a role activation that ended never changes again'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.role IS DISTINCT FROM OLD.role OR NEW.session_id IS DISTINCT FROM OLD.session_id
       OR NEW.reason IS DISTINCT FROM OLD.reason
       OR NEW.started_at IS DISTINCT FROM OLD.started_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.justification IS DISTINCT FROM OLD.justification
       OR NEW.ticket_id IS DISTINCT FROM OLD.ticket_id THEN
        RAISE EXCEPTION 'a role activation can only be closed'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.ended_at > now() + interval '1 minute' THEN
        RAISE EXCEPTION 'a role activation never ends in the future'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""

INSERT_OPEN = """
CREATE FUNCTION role_activations_insert_open() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.ended_at IS NOT NULL OR NEW.end_reason IS NOT NULL THEN
        RAISE EXCEPTION 'a role activation starts open'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.started_at > now() + interval '1 minute' THEN
        RAISE EXCEPTION 'a role activation never starts in the future'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$
"""


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=40)


def upgrade() -> None:
    roles = ", ".join(f"'{r}'" for r in ROLES)
    op.create_table(
        "role_activations",
        sa.Column("id", sa.Uuid(), server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=40), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column("reason", _enum("role_activation_reason", *REASONS), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("end_reason", _enum("role_activation_end_reason", *END_REASONS), nullable=True),
        sa.Column("justification", sa.String(length=200), nullable=True),
        sa.Column("ticket_id", sa.String(length=32), nullable=True),
        sa.CheckConstraint(f"role IN ({roles})", name=op.f("ck_role_activations_role_known")),
        sa.CheckConstraint(
            "expires_at > started_at", name=op.f("ck_role_activations_expires_after_start")
        ),
        sa.CheckConstraint(
            "(ended_at IS NULL) = (end_reason IS NULL)",
            name=op.f("ck_role_activations_ended_with_reason"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= started_at",
            name=op.f("ck_role_activations_ended_after_start"),
        ),
        sa.CheckConstraint(
            "expires_at - started_at <= interval '8 hours'",
            name=op.f("ck_role_activations_time_box_max"),
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at <= expires_at",
            name=op.f("ck_role_activations_ended_by_expiry"),
        ),
        sa.CheckConstraint(
            "end_reason IS DISTINCT FROM 'expired' OR ended_at = expires_at",
            name=op.f("ck_role_activations_expired_at_expiry"),
        ),
        sa.CheckConstraint(
            "(reason = 'requested') = (justification IS NOT NULL)",
            name=op.f("ck_role_activations_justified_if_requested"),
        ),
        sa.CheckConstraint(
            "char_length(justification) <= 200",
            name=op.f("ck_role_activations_justification_length"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_role_activations")),
    )
    op.create_index(
        "ix_role_activations_open_role",
        "role_activations",
        ["session_id", "role"],
        unique=True,
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.create_index(
        "ix_role_activations_user_started", "role_activations", ["user_id", "started_at"]
    )
    op.create_index(
        "ix_role_activations_due",
        "role_activations",
        ["expires_at"],
        postgresql_where=sa.text("ended_at IS NULL"),
    )
    op.execute(ONLY_CLOSE)
    op.execute(
        "CREATE TRIGGER role_activations_only_close BEFORE UPDATE ON role_activations "
        "FOR EACH ROW EXECUTE FUNCTION role_activations_only_close()"
    )
    op.execute(INSERT_OPEN)
    op.execute(
        "CREATE TRIGGER role_activations_insert_open BEFORE INSERT ON role_activations "
        "FOR EACH ROW EXECUTE FUNCTION role_activations_insert_open()"
    )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON role_activations FROM app_rw")
    op.execute(f"GRANT UPDATE ({', '.join(CLOSABLE)}) ON role_activations TO app_rw")
    op.add_column(
        "users",
        sa.Column(
            "roles_synced_at",
            sa.DateTime(timezone=True),
            nullable=True,
            comment="When roles were last set from a validated ID token (LV-040 RR-3).",
        ),
    )


def downgrade() -> None:
    op.drop_column("users", "roles_synced_at")
    op.drop_table("role_activations")
    op.execute("DROP FUNCTION IF EXISTS role_activations_insert_open()")
    op.execute("DROP FUNCTION IF EXISTS role_activations_only_close()")
