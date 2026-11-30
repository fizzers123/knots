"""The role probe against real PostgreSQL roles (skipped without a server)."""

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url

from vibesoar_api.security import Service, Violation
from vibesoar_api.security.dbrole import database_probe

from .conftest import LoginRoles, libpq


async def test_a_plain_member_of_app_rw_passes(login_roles: LoginRoles) -> None:
    url = login_roles.create(member_of=("app_rw",))
    posture = await database_probe(url)()
    assert posture.error is None
    assert posture.violations == frozenset()
    assert posture.status == "ok"


async def test_the_bootstrap_superuser_fails(database_url: str) -> None:
    posture = await database_probe(database_url)()
    assert posture.status == "fail"
    assert Violation.SUPERUSER in posture.violations
    assert Violation.TABLE_OWNER in posture.violations
    assert Violation.SCHEMA_OWNER in posture.violations


async def test_bypassrls_fails(login_roles: LoginRoles) -> None:
    url = login_roles.create("BYPASSRLS", member_of=("app_rw",))
    posture = await database_probe(url)()
    assert posture.violations == {Violation.BYPASS_RLS}


async def test_createrole_fails(login_roles: LoginRoles) -> None:
    url = login_roles.create("CREATEROLE", member_of=("app_rw",))
    assert (await database_probe(url)()).violations == {Violation.CREATEROLE}


async def test_missing_app_rw_membership_fails(login_roles: LoginRoles) -> None:
    url = login_roles.create()
    assert (await database_probe(url)()).violations == {Violation.MISSING_SERVICE_ROLE}


async def test_owning_a_table_fails(login_roles: LoginRoles, database_url: str) -> None:
    url = login_roles.create(member_of=("app_rw",))
    role = make_url(url).username
    assert role is not None
    with psycopg.connect(libpq(database_url), autocommit=True) as conn:
        conn.execute(sql.SQL("ALTER TABLE secrets_ref OWNER TO {}").format(sql.Identifier(role)))
        try:
            posture = await database_probe(url)()
        finally:
            conn.execute("ALTER TABLE secrets_ref OWNER TO CURRENT_USER")
    assert posture.violations == {Violation.TABLE_OWNER}


async def test_membership_in_the_owner_role_fails(
    login_roles: LoginRoles, database_url: str
) -> None:
    """Being able to SET ROLE to the owner is as good as being the owner."""
    owner = make_url(database_url).username
    assert owner is not None
    url = login_roles.create(member_of=("app_rw", owner))
    posture = await database_probe(url)()
    assert {
        Violation.TABLE_OWNER,
        Violation.PRIVILEGED_MEMBERSHIP,
        Violation.SCHEMA_OWNER,
    } <= posture.violations


async def test_create_on_the_schema_fails(login_roles: LoginRoles, database_url: str) -> None:
    url = login_roles.create(member_of=("app_rw",))
    role = make_url(url).username
    assert role is not None
    with psycopg.connect(libpq(database_url), autocommit=True) as conn:
        conn.execute(sql.SQL("GRANT CREATE ON SCHEMA public TO {}").format(sql.Identifier(role)))
        try:
            posture = await database_probe(url)()
        finally:
            conn.execute(
                sql.SQL("REVOKE CREATE ON SCHEMA public FROM {}").format(sql.Identifier(role))
            )
    assert posture.violations == {Violation.SCHEMA_CREATE}


async def test_owning_the_database_fails(login_roles: LoginRoles, database_url: str) -> None:
    """The database owner is in pg_database_owner, which owns schema public (PG 15+)."""
    url = login_roles.create(member_of=("app_rw",))
    role = make_url(url).username
    database = make_url(database_url).database
    assert role is not None
    assert database is not None
    with psycopg.connect(libpq(database_url), autocommit=True) as conn:
        conn.execute(
            sql.SQL("ALTER DATABASE {} OWNER TO {}").format(
                sql.Identifier(database), sql.Identifier(role)
            )
        )
        try:
            posture = await database_probe(url)()
        finally:
            conn.execute(
                sql.SQL("ALTER DATABASE {} OWNER TO CURRENT_USER").format(sql.Identifier(database))
            )
    assert {Violation.DATABASE_OWNER, Violation.SCHEMA_OWNER} <= posture.violations


async def test_replication_fails(login_roles: LoginRoles) -> None:
    url = login_roles.create("REPLICATION", member_of=("app_rw",))
    assert (await database_probe(url)()).violations == {Violation.REPLICATION}


@pytest.mark.parametrize(
    "predefined",
    [
        "pg_read_all_data",
        "pg_write_all_data",
        "pg_read_server_files",
        "pg_write_server_files",
        "pg_execute_server_program",
    ],
)
async def test_dangerous_predefined_roles_fail(login_roles: LoginRoles, predefined: str) -> None:
    url = login_roles.create(member_of=("app_rw", predefined))
    assert (await database_probe(url)()).violations == {Violation.PREDEFINED_ROLE}


@pytest.mark.parametrize(
    "service", [Service.API, Service.WORKER, Service.ACTIVITY, Service.IDENTITY]
)
async def test_app_services_must_not_append_to_the_audit_log(
    login_roles: LoginRoles, service: Service
) -> None:
    url = login_roles.create(member_of=("app_rw", "audit_append"))
    posture = await database_probe(url, service=service)()
    assert posture.violations == {Violation.FOREIGN_SERVICE_ROLE}


async def test_the_audit_writer_role_passes_as_audit(login_roles: LoginRoles) -> None:
    """It passes as the audit service, and fails as an application service."""
    url = login_roles.create(member_of=("audit_append",))
    assert (await database_probe(url, service=Service.AUDIT)()).status == "ok"
    assert (await database_probe(url, service=Service.API)()).violations == {
        Violation.MISSING_SERVICE_ROLE,
        Violation.FOREIGN_SERVICE_ROLE,
    }


async def test_the_audit_writer_must_not_write_business_tables(login_roles: LoginRoles) -> None:
    url = login_roles.create(member_of=("audit_append", "app_rw"))
    posture = await database_probe(url, service=Service.AUDIT)()
    assert posture.violations == {Violation.FOREIGN_SERVICE_ROLE}
