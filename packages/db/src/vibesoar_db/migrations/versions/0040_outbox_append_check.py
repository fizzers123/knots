"""The outbox refuses forged events (FT-080, threat model F-OUTBOX-APPEND and LT-C5).

Until now ``outbox_append ... WITH CHECK (true)`` let ``app_rw`` append any event, also for
a ticket the session cannot see and in the name of anyone. The append check binds what a
database check can bind with one shared login (``vibesoar_db.outbox``):

1. **System scope** (``vibesoar.system_scope = 'on'``, KNOTS' own writers: the worker, the
   activity consumer, the identity reconciler, sweeps, seeds) appends as before: every
   ticket, any actor, ticket-less events.
2. **Outside system scope** (a person's request, or a transaction with no scope at all,
   such as the auth event sink before a session exists):

   - an event that belongs to a ticket (``outbox_ticket_id``: the aggregate, else
     ``payload.ticketId``) needs that ticket to be **visible to the session** under the
     ``tickets`` policies (clearance and grants); ticket-less events stay allowed;
   - once the session declares its actor (``vibesoar.actor_id``, set with the person's
     scope), ``actor_id`` must be that person or ``NULL`` (KNOTS itself, for example a
     transition KNOTS makes in the person's request), **never another person**.
3. **System kinds** (``outbox_system_kind``): the event kinds only KNOTS' own system
   writers emit, the ones a forger would want most (a connector action that ran, a
   playbook step, an alert attached by detection, a canary or Bronze integrity record).
   They need system scope, and, once ``outbox_system_logins`` lists a login, a session
   whose login (``session_user``, which ``SET ROLE`` does not change) is listed or is a
   member of the owner role (migrations and seeds). The table is empty after this
   revision, so nothing changes until a deployment registers a separate worker login;
   ``app_rw`` may read it but never change it.

With the shared login (LT-C5) the session settings are declared by the same code that
appends, so (2) and the scope part of (3) guard against mistakes (an event for a ticket
named in a request body, an actor taken from input), not against code execution in the
API. Only the login registration in (3) is a boundary against a compromised API.

``SYSTEM_EVENT_TYPES`` and ``SYSTEM_EVENT_PREFIXES`` are a frozen copy of
``vibesoar_db.outbox`` at 0040; ``packages/db/tests/test_outbox_append_schema.py`` keeps the
two equal.

Default privileges (0010) give ``app_rw`` every DML grant; it may only read
``outbox_system_logins``.

Revision ID: 0040
Revises: 0039
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0040"
down_revision: str | None = "0039"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SYSTEM_EVENT_TYPES = (
    "action_run.succeeded",
    "action_run.failed",
    "detection.alert_attached",
    "signal.canary_impersonation",
    "canary.integrity_violation",
    "canary.run_finished",
    "bronze.sealed",
    "bronze.purged",
)
SYSTEM_EVENT_PREFIXES = ("playbook.",)

TICKET = "outbox_ticket_id(outbox.aggregate_type, outbox.aggregate_id, outbox.payload)"
APPEND_CHECK = f"""
    CASE
        WHEN outbox_system_kind(outbox.event_type)
            THEN vibesoar_system_scope() AND outbox_system_login()
        WHEN vibesoar_system_scope() THEN true
        ELSE (outbox.actor_id IS NULL
              OR vibesoar_session_actor() IS NULL
              OR outbox.actor_id = vibesoar_session_actor())
         AND ({TICKET} IS NULL
              OR EXISTS (SELECT 1 FROM tickets t WHERE t.id = {TICKET}))
    END
"""  # noqa: S608 - constants


def _array(values: Sequence[str]) -> str:
    return "ARRAY[" + ", ".join(f"'{v}'" for v in values) + "]::text[]"


def upgrade() -> None:
    op.create_table(
        "outbox_system_logins",
        sa.Column("login", sa.String(length=63), nullable=False),
        sa.Column(
            "registered_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("login", name=op.f("pk_outbox_system_logins")),
    )
    op.execute("REVOKE ALL ON outbox_system_logins FROM app_rw")
    op.execute("GRANT SELECT ON outbox_system_logins TO app_rw")

    op.execute(
        """
        CREATE FUNCTION vibesoar_session_actor() RETURNS text
        LANGUAGE sql STABLE PARALLEL SAFE AS $$
            SELECT nullif(current_setting('vibesoar.actor_id', true), '')
        $$
        """
    )
    op.execute(
        f"""
        CREATE FUNCTION outbox_system_kind(event_type text) RETURNS boolean
        LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
            SELECT event_type = ANY ({_array(SYSTEM_EVENT_TYPES)})
                OR EXISTS (SELECT 1 FROM unnest({_array(SYSTEM_EVENT_PREFIXES)}) AS p(prefix)
                           WHERE starts_with(event_type, p.prefix))
        $$
        """  # noqa: S608 - constants
    )
    op.execute(
        """
        CREATE FUNCTION outbox_system_login() RETURNS boolean
        LANGUAGE sql STABLE PARALLEL SAFE AS $$
            SELECT NOT EXISTS (SELECT 1 FROM outbox_system_logins)
                OR EXISTS (SELECT 1 FROM outbox_system_logins l
                           WHERE l.login = session_user::text)
                OR pg_has_role(session_user, 'vibesoar_owner', 'MEMBER')
        $$
        """
    )

    op.execute("DROP POLICY outbox_append ON outbox")
    op.execute(
        f"CREATE POLICY outbox_append ON outbox FOR INSERT TO app_rw WITH CHECK ({APPEND_CHECK})"
    )


def downgrade() -> None:
    op.execute("DROP POLICY outbox_append ON outbox")
    op.execute("CREATE POLICY outbox_append ON outbox FOR INSERT TO app_rw WITH CHECK (true)")
    op.execute("DROP FUNCTION IF EXISTS outbox_system_login()")
    op.execute("DROP FUNCTION IF EXISTS outbox_system_kind(text)")
    op.execute("DROP FUNCTION IF EXISTS vibesoar_session_actor()")
    op.drop_table("outbox_system_logins")
