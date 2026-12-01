"""Login roles per process, so nothing but migrations runs as the database owner.

``vs-db login-roles`` creates or updates, idempotently:

- ``vibesoar_app``: member of ``app_rw``, for the API, the activity consumer and the
  identity reconciler. Row level security applies to it.
- ``vibesoar_worker``: member of ``app_rw``, for the worker only, and registered in
  ``outbox_system_logins`` (migration 0040, FT-080): from then on only its sessions (and
  the owner's) append the system event kinds (``vibesoar_db.outbox``), even in system scope.
- ``vibesoar_audit``: member of ``audit_append``, for the audit writer only.

None is superuser, owner, ``CREATEROLE`` or ``BYPASSRLS``. The passwords come from
``VIBESOAR_APP_DB_PASSWORD``, ``VIBESOAR_WORKER_DB_PASSWORD`` and
``VIBESOAR_AUDIT_DB_PASSWORD``; the command refuses to run without them and never prints
them. Run it as the owner, after ``vs-db migrate``, once per database.
"""

from dataclasses import dataclass

import psycopg
from psycopg import sql
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_db.outbox import register_system_login


class LoginRoleSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    app_db_password: SecretStr | None = None
    worker_db_password: SecretStr | None = None
    audit_db_password: SecretStr | None = None


@dataclass(frozen=True)
class LoginRole:
    name: str
    member_of: str
    password: SecretStr
    system_writer: bool = False


APP_LOGIN = "vibesoar_app"
WORKER_LOGIN = "vibesoar_worker"
AUDIT_LOGIN = "vibesoar_audit"


class MissingPasswordError(ValueError):
    pass


def planned_roles(settings: LoginRoleSettings) -> list[LoginRole]:
    missing = [
        name
        for name, value in (
            ("VIBESOAR_APP_DB_PASSWORD", settings.app_db_password),
            ("VIBESOAR_WORKER_DB_PASSWORD", settings.worker_db_password),
            ("VIBESOAR_AUDIT_DB_PASSWORD", settings.audit_db_password),
        )
        if value is None or not value.get_secret_value()
    ]
    if (
        missing
        or settings.app_db_password is None
        or settings.worker_db_password is None
        or settings.audit_db_password is None
    ):
        msg = f"set {', '.join(missing)}"
        raise MissingPasswordError(msg)
    return [
        LoginRole(APP_LOGIN, "app_rw", settings.app_db_password),
        LoginRole(WORKER_LOGIN, "app_rw", settings.worker_db_password, system_writer=True),
        LoginRole(AUDIT_LOGIN, "audit_append", settings.audit_db_password),
    ]


CONCURRENT_CREATION = (psycopg.errors.DuplicateObject, psycopg.errors.UniqueViolation)
"""What a concurrent creator of the same role or membership leaves behind (AN-130)."""


def ensure(conn: psycopg.Connection[tuple[object, ...]], roles: list[LoginRole]) -> None:
    """Create or update each role; grant its group. Safe to run any number of times.

    Roles and memberships are cluster-wide: another session may create the same one between
    the lookup and the write. That write then fails inside its savepoint and is retried
    once, when the lookup sees the committed role and updates it (AN-130)."""
    for role in roles:
        try:
            _create_or_update(conn, role)
        except CONCURRENT_CREATION:
            _create_or_update(conn, role)
        if role.system_writer:
            register_system_login(conn, role.name)


def _create_or_update(conn: psycopg.Connection[tuple[object, ...]], role: LoginRole) -> None:
    name = sql.Identifier(role.name)
    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role.name,)).fetchone()
    verb = sql.SQL("ALTER ROLE") if exists else sql.SQL("CREATE ROLE")
    with conn.transaction():
        conn.execute(
            sql.SQL(
                "{verb} {name} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS "
                "PASSWORD {password}"
            ).format(
                verb=verb,
                name=name,
                password=sql.Literal(role.password.get_secret_value()),
            )
        )
        conn.execute(
            sql.SQL("GRANT {group} TO {name}").format(
                group=sql.Identifier(role.member_of), name=name
            )
        )
