"""Startup and readiness check of each service's database role (VS-011 review M6, NFR-07).

Row level security binds only roles that are neither superuser nor ``BYPASSRLS`` and do
not own the tables. The append-only triggers on ``audit_log`` bind everybody, but a table
or schema owner can disable or drop them. So a service's login role (``session_user``,
which can always ``RESET ROLE`` back to itself) must have none of these powers:

======================  ===============================================================
violation               meaning
======================  ===============================================================
superuser               ``rolsuper``: bypasses RLS, triggers can be disabled
bypassrls               ``rolbypassrls``: RLS does not apply
replication             ``rolreplication``: can stream every row of the cluster
privileged_membership   member of a role that is superuser, ``BYPASSRLS`` or replication
predefined_role         member of ``pg_read_all_data``, ``pg_write_all_data``,
                        ``pg_read_server_files``, ``pg_write_server_files`` or
                        ``pg_execute_server_program``
table_owner             owns (or is a member of the owner of) a table, view or sequence
schema_owner            owns ``public``: may drop any object in it, ``audit_log`` included
database_owner          owns the database (and is therefore in ``pg_database_owner``)
schema_create           may create objects in ``public`` (shadowing, trojan functions)
createrole              may create and grant roles
missing_service_role    not a member of the service's role (``app_rw`` or ``audit_append``)
foreign_service_role    also a member of the other service role: the API and worker must
                        not append to the audit log, the audit writer must not write
                        business tables (separation of duties)
======================  ===============================================================

Expected roles: ``api``, ``worker``, ``activity`` (consumer) and ``identity`` (reconciler)
use ``app_rw`` only; ``audit`` (the audit writer) uses ``audit_append`` only.

The mode is always ``strict`` in production: startup is refused on any violation or when
the role cannot be checked, and ``/readyz`` answers 503 meanwhile. ``warn`` (local default)
logs a warning and reports ``dbRole: warn``.

When the check cannot run, the posture names the class of the error and its reason code
(AN-084, ``vibesoar_db.logs.reason_code``): the database's answer (``database_unreachable``,
``database_authentication_failed``, ``database_missing``, ...), ``database_timeout`` when
the check outran its timeout, ``database_role_missing`` when the login has no row in
``pg_roles``. Never the error's text: libpq's carries the host, the user and the database.

Lives in ``vibesoar_db`` so the worker and ``vs-audit`` use it without the API package;
``vibesoar_api.security.dbrole`` re-exports it.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Literal

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_db import logs
from vibesoar_db.settings import DbSettings, sqlalchemy_url

log = structlog.get_logger("vibesoar.security")

APP_ROLE: Final = "app_rw"
AUDIT_ROLE: Final = "audit_append"
SCHEMAS: Final = ("public",)
DANGEROUS_PREDEFINED: Final = (
    "pg_read_all_data",
    "pg_write_all_data",
    "pg_read_server_files",
    "pg_write_server_files",
    "pg_execute_server_program",
)


class Service(StrEnum):
    API = "api"
    WORKER = "worker"
    ACTIVITY = "activity"
    IDENTITY = "identity"
    AUDIT = "audit"

    @property
    def expected_role(self) -> str:
        return AUDIT_ROLE if self is Service.AUDIT else APP_ROLE

    @property
    def forbidden_role(self) -> str:
        return APP_ROLE if self is Service.AUDIT else AUDIT_ROLE


class Violation(StrEnum):
    SUPERUSER = "superuser"
    BYPASS_RLS = "bypassrls"
    PRIVILEGED_MEMBERSHIP = "privileged_membership"
    TABLE_OWNER = "table_owner"
    SCHEMA_OWNER = "schema_owner"
    DATABASE_OWNER = "database_owner"
    SCHEMA_CREATE = "schema_create"
    CREATEROLE = "createrole"
    REPLICATION = "replication"
    PREDEFINED_ROLE = "predefined_role"
    MISSING_SERVICE_ROLE = "missing_service_role"
    FOREIGN_SERVICE_ROLE = "foreign_service_role"


Status = Literal["ok", "fail", "unknown"]


@dataclass(frozen=True)
class DbRolePosture:
    role: str | None
    violations: frozenset[Violation] = frozenset()
    error: str | None = None
    """Exception class name when the check could not run. Never the message (it may hold
    the connection URL)."""
    reason: str | None = None
    """The reason code of that error (AN-080's codes), when one names it."""
    sqlstate: str | None = None
    """The SQLSTATE of that error, when the database answered with one."""

    @property
    def status(self) -> Status:
        if self.error is not None:
            return "unknown"
        return "fail" if self.violations else "ok"


Probe = Callable[[], Awaitable[DbRolePosture]]


class RoleCheckTimeoutError(TimeoutError):
    """The check did not finish within its timeout."""

    reason = logs.StartupReason.DATABASE_TIMEOUT


class RoleNotFoundError(LookupError):
    """``pg_roles`` holds no row for ``session_user``."""

    reason = logs.StartupReason.DATABASE_ROLE_MISSING


def unknown_posture(error: BaseException) -> DbRolePosture:
    """The posture of a check that could not run: the error by class and reason code."""
    return DbRolePosture(
        role=None,
        error=type(error).__name__,
        reason=logs.reason_code(error),
        sqlstate=logs.sqlstate(error),
    )


POSTURE_SQL = text(
    """
    SELECT r.rolname,
           r.rolsuper,
           r.rolbypassrls,
           r.rolcreaterole,
           r.rolreplication,
           EXISTS (SELECT 1 FROM pg_roles p
                   WHERE p.oid <> r.oid AND (p.rolsuper OR p.rolbypassrls OR p.rolreplication)
                     AND pg_has_role(r.oid, p.oid, 'MEMBER')) AS privileged_membership,
           EXISTS (SELECT 1 FROM pg_roles p
                   WHERE p.rolname = ANY(:predefined)
                     AND pg_has_role(r.oid, p.oid, 'MEMBER')) AS predefined_role,
           EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                   WHERE n.nspname = ANY(:schemas)
                     AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
                     AND pg_has_role(r.oid, c.relowner, 'MEMBER')) AS table_owner,
           EXISTS (SELECT 1 FROM pg_namespace n
                   WHERE n.nspname = ANY(:schemas)
                     AND pg_has_role(r.oid, n.nspowner, 'MEMBER')) AS schema_owner,
           EXISTS (SELECT 1 FROM pg_database d
                   WHERE d.datname = current_database()
                     AND pg_has_role(r.oid, d.datdba, 'MEMBER')) AS database_owner,
           EXISTS (SELECT 1 FROM pg_namespace n
                   WHERE n.nspname = ANY(:schemas)
                     AND has_schema_privilege(r.oid, n.oid, 'CREATE')) AS schema_create,
           EXISTS (SELECT 1 FROM pg_roles a
                   WHERE a.rolname = :expected_role
                     AND pg_has_role(r.oid, a.oid, 'MEMBER')) AS expected_member,
           EXISTS (SELECT 1 FROM pg_roles a
                   WHERE a.rolname = :forbidden_role
                     AND pg_has_role(r.oid, a.oid, 'MEMBER')) AS forbidden_member
    FROM pg_roles r
    WHERE r.rolname = session_user
    """
)

_FLAGS: Final = (
    ("rolsuper", Violation.SUPERUSER),
    ("rolbypassrls", Violation.BYPASS_RLS),
    ("rolcreaterole", Violation.CREATEROLE),
    ("rolreplication", Violation.REPLICATION),
    ("predefined_role", Violation.PREDEFINED_ROLE),
    ("forbidden_member", Violation.FOREIGN_SERVICE_ROLE),
    ("privileged_membership", Violation.PRIVILEGED_MEMBERSHIP),
    ("table_owner", Violation.TABLE_OWNER),
    ("schema_owner", Violation.SCHEMA_OWNER),
    ("database_owner", Violation.DATABASE_OWNER),
    ("schema_create", Violation.SCHEMA_CREATE),
)


def violations_of(row: dict[str, object]) -> frozenset[Violation]:
    found = {violation for column, violation in _FLAGS if row.get(column) is True}
    if row.get("expected_member") is not True:
        found.add(Violation.MISSING_SERVICE_ROLE)
    return frozenset(found)


def database_probe(
    url: str | None = None, *, service: Service = Service.API, timeout_seconds: float = 3.0
) -> Probe:
    """A probe that opens one short-lived connection (no pool shared with requests)."""

    async def probe() -> DbRolePosture:
        raw = url if url is not None else DbSettings().database_url.get_secret_value()
        engine = create_async_engine(
            sqlalchemy_url(raw),
            poolclass=NullPool,
            hide_parameters=True,
            connect_args={"connect_timeout": max(1, int(timeout_seconds))},
        )
        try:
            values = await _posture_row(engine, service, timeout_seconds)
        except Exception as exc:
            return unknown_posture(exc)
        finally:
            await engine.dispose()
        return DbRolePosture(role=str(values["rolname"]), violations=violations_of(values))

    return probe


async def _posture_row(
    engine: AsyncEngine, service: Service, timeout_seconds: float
) -> dict[str, object]:
    """The role's row, else :class:`RoleCheckTimeoutError` or :class:`RoleNotFoundError`."""
    try:
        async with asyncio.timeout(timeout_seconds), engine.connect() as conn:
            result = await conn.execute(
                POSTURE_SQL,
                {
                    "schemas": list(SCHEMAS),
                    "predefined": list(DANGEROUS_PREDEFINED),
                    "expected_role": service.expected_role,
                    "forbidden_role": service.forbidden_role,
                },
            )
            row = result.mappings().one_or_none()
    except TimeoutError as exc:
        raise RoleCheckTimeoutError from exc
    if row is None:
        raise RoleNotFoundError
    return {str(k): v for k, v in row.items()}


@dataclass
class PostureCache:
    """The last probe result, refreshed after ``ttl_seconds``.

    Single flight: concurrent ``/readyz`` calls share one probe instead of each opening a
    database connection (review L2). The lock belongs to the running event loop.
    """

    probe: Probe
    ttl_seconds: float
    clock: Callable[[], float]
    result: DbRolePosture | None = None
    checked_at: float = field(default=0.0)
    _lock: asyncio.Lock | None = None
    _lock_loop: asyncio.AbstractEventLoop | None = None

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock, self._lock_loop = asyncio.Lock(), loop
        return self._lock

    def _fresh(self) -> bool:
        return self.result is not None and self.clock() - self.checked_at < self.ttl_seconds

    async def refresh(self) -> DbRolePosture:
        async with self._get_lock():
            return await self._probe()

    async def _probe(self) -> DbRolePosture:
        self.result = await self.probe()
        self.checked_at = self.clock()
        return self.result

    async def current(self) -> DbRolePosture:
        """The cached posture while fresh, else a new probe. Checked again under the lock:
        another request may have refreshed it while this one waited."""
        if self._fresh() and self.result is not None:
            return self.result
        async with self._get_lock():
            if self._fresh() and self.result is not None:
                return self.result
            return await self._probe()


class UnsafeDatabaseRoleError(RuntimeError):
    """Raised at startup in strict mode. Uvicorn then refuses to start the API."""


def describe(posture: DbRolePosture) -> dict[str, str | list[str] | None]:
    return {
        "role": posture.role,
        "status": posture.status,
        "violations": sorted(v.value for v in posture.violations),
        "error": posture.error,
        "reason": posture.reason,
        "sqlstate": posture.sqlstate,
    }
