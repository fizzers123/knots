"""The outbox's system-login check reads the real registration table (FT-090, FT-R6).

``outbox_system_login()`` (0040) named ``outbox_system_logins`` without a schema, as a SQL
function without a ``search_path`` of its own. PostgreSQL resolves a table name in the
session's temporary schema first, and every login may create temporary tables by default,
so the API's login could create its own temporary ``outbox_system_logins`` (empty, or
naming itself) and pass the one check FT-081 made a boundary against a compromised API:
the system event kinds only the worker's registered login appends.

This revision recreates the function with the convention of the ``SECURITY DEFINER``
functions (0011, 0042): a fixed ``search_path = public, pg_temp`` and the table named with
its schema. The body is otherwise 0040's. The downgrade restores 0040's function
(``CREATE OR REPLACE`` without ``SET`` drops the fixed path).

Revision ID: 0046
Revises: 0045
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0046"
down_revision: str | None = "0045"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION outbox_system_login() RETURNS boolean
        LANGUAGE sql STABLE PARALLEL SAFE
        SET search_path = public, pg_temp
        AS $$
            SELECT NOT EXISTS (SELECT 1 FROM public.outbox_system_logins)
                OR EXISTS (SELECT 1 FROM public.outbox_system_logins l
                           WHERE l.login = session_user::text)
                OR pg_has_role(session_user, 'vibesoar_owner', 'MEMBER')
        $$
        """
    )


def downgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION outbox_system_login() RETURNS boolean
        LANGUAGE sql STABLE PARALLEL SAFE AS $$
            SELECT NOT EXISTS (SELECT 1 FROM outbox_system_logins)
                OR EXISTS (SELECT 1 FROM outbox_system_logins l
                           WHERE l.login = session_user::text)
                OR pg_has_role(session_user, 'vibesoar_owner', 'MEMBER')
        $$
        """
    )
