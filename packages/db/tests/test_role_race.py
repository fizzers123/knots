"""AN-130: parallel migrations on a server that lacks the cluster-wide roles all succeed.

Roles and role memberships belong to the server, not to a database, and an upgrade is one
transaction. On a new server the test workers' scratch databases migrate at once: the
first upgrade creates ``app_rw`` and keeps it uncommitted for its whole chain, the others
wait for it and used to fail with ``unique_violation`` on ``pg_authid_rolname_index``.

The shared test server already has the real roles, so the race is replayed with the
migrations' own role statements for fresh, random role names: one leader runs the
statement and keeps its transaction open (as a migration does), the followers run the same
statement and block on it, then the leader commits. Every name starts with
``TEST_ROLE_PREFIX`` and is dropped in the fixture's teardown, also when a test fails.
"""

import importlib.util
import multiprocessing
import secrets
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import sql
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from vibesoar_db.login_roles import LoginRole, ensure
from vibesoar_db.migrate import current_revision, upgrade

Conn = psycopg.Connection[tuple[object, ...]]
Write = Callable[[Conn], None]

VERSIONS = Path(__file__).resolve().parents[1] / "src/vibesoar_db/migrations/versions"
FOLLOWERS = 3
PARALLEL_MIGRATIONS = 3
BLOCKED_DEADLINE_SECONDS = 30.0
POLL_SECONDS = 0.05
TEST_ROLE_PREFIX = "vs_an130_"
WAITING_FOR_A_LOCK = (
    "SELECT count(*) FROM pg_stat_activity WHERE pid = ANY(%s) AND wait_event_type = 'Lock'"
)
REAL_ROLES = frozenset(
    {
        "app_rw",
        "app_ro",
        "audit_append",
        "readonly",
        "vibesoar",
        "vibesoar_owner",
        "vibesoar_app",
        "vibesoar_worker",
        "vibesoar_audit",
        "vibesoar_backup",
    }
)
"""The roles a real stack uses: a test role never has one of these names."""


def _load(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROLES_0002 = _load(VERSIONS / "0002_roles_audit_rls.py")
OWNER_0010 = _load(VERSIONS / "0010_owner_role_force_rls.py")


def create_role_once(role: str) -> str:
    """0002's statement for one group role."""
    statement = ROLES_0002.create_role_once(role)
    assert isinstance(statement, str)
    return statement


def owner_role_for_current_user(owner: str) -> str:
    """0010's statement for the owner role and the login's membership."""
    statement = OWNER_0010.owner_role_for_current_user(owner)
    assert isinstance(statement, str)
    return statement


def group_roles() -> tuple[str, ...]:
    roles = ROLES_0002.ROLES
    assert isinstance(roles, tuple)
    return tuple(str(role) for role in roles)


def owner_role() -> str:
    owner = OWNER_0010.OWNER
    assert isinstance(owner, str)
    return owner


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture
def server(database_url: str) -> str:
    """The session's scratch database: roles made from it are the server's."""
    return _libpq(database_url)


@pytest.fixture
def fresh_role(server: str) -> Iterator[Callable[[], str]]:
    """Makes unused role names; drops every one afterwards, newest first."""
    made: list[str] = []

    def make() -> str:
        name = f"{TEST_ROLE_PREFIX}{secrets.token_hex(4)}"
        assert name not in REAL_ROLES
        made.append(name)
        return name

    yield make
    with psycopg.connect(server, autocommit=True) as admin:
        for name in reversed(made):
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


def _attempt(conn: Conn, write: Write) -> psycopg.Error | None:
    try:
        write(conn)
        conn.commit()
    except psycopg.Error as error:
        conn.rollback()
        return error
    return None


def _wait_until_blocked(monitor: Conn, pids: list[int]) -> None:
    """Until every follower waits for a lock, which here is the leader's open transaction."""
    deadline = time.monotonic() + BLOCKED_DEADLINE_SECONDS
    while time.monotonic() < deadline:
        row = monitor.execute(WAITING_FOR_A_LOCK, (pids,)).fetchone()
        if row == (len(pids),):
            return
        time.sleep(POLL_SECONDS)
    msg = f"the followers did not all wait for the leader within {BLOCKED_DEADLINE_SECONDS}s"
    raise AssertionError(msg)


def race(server: str, write: Write, followers_count: int = FOLLOWERS) -> list[psycopg.Error | None]:
    """The leader writes and holds its transaction; the followers write the same and block;
    the leader commits. Returns the leader's outcome, then each follower's."""
    with ExitStack() as stack:
        monitor = stack.enter_context(psycopg.connect(server, autocommit=True))
        leader = stack.enter_context(psycopg.connect(server))
        followers = [stack.enter_context(psycopg.connect(server)) for _ in range(followers_count)]
        write(leader)
        with ThreadPoolExecutor(followers_count) as pool:
            outcomes = [pool.submit(_attempt, follower, write) for follower in followers]
            try:
                _wait_until_blocked(monitor, [f.info.backend_pid for f in followers])
            finally:
                leader.commit()
            return [None, *(outcome.result() for outcome in outcomes)]


def _executes(statement: str) -> Write:
    def write(conn: Conn) -> None:
        conn.execute(statement.encode())

    return write


def _roles_named(conn: Conn, name: str) -> int:
    row = conn.execute("SELECT count(*) FROM pg_roles WHERE rolname = %s", (name,)).fetchone()
    assert row is not None
    count = row[0]
    assert isinstance(count, int)
    return count


def test_concurrent_creators_of_a_missing_group_role_all_succeed(
    server: str, fresh_role: Callable[[], str], conn: Conn
) -> None:
    """0002's statement, as N migrations of different databases run it at once."""
    role = fresh_role()
    outcomes = race(server, _executes(create_role_once(role)))
    assert outcomes == [None] * (FOLLOWERS + 1)
    assert _roles_named(conn, role) == 1


def test_concurrent_creators_of_a_missing_owner_role_all_succeed(
    server: str, fresh_role: Callable[[], str], conn: Conn
) -> None:
    """0010's statement (the owner role, and the login's membership), N at once."""
    owner = fresh_role()
    outcomes = race(server, _executes(owner_role_for_current_user(owner)))
    assert outcomes == [None] * (FOLLOWERS + 1)
    assert _roles_named(conn, owner) == 1


def test_a_login_without_createrole_migrates_when_the_roles_exist(
    conn: Conn, fresh_role: Callable[[], str]
) -> None:
    """The ``IF NOT EXISTS`` path stays: with the roles in place, a migration login without
    ``CREATEROLE`` (a member of the owner role, as 0010 requires) never tries to create one.
    Everything happens in this test's transaction, which is rolled back."""
    row = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user").fetchone()
    if row != (True,):
        pytest.skip("needs a superuser test server to switch to a login without CREATEROLE")
    login = fresh_role()
    conn.execute(
        sql.SQL("CREATE ROLE {} NOLOGIN NOCREATEROLE NOSUPERUSER IN ROLE {}").format(
            sql.Identifier(login), sql.Identifier(owner_role())
        )
    )
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(login)))
    for role in group_roles():
        conn.execute(create_role_once(role).encode())
    conn.execute(owner_role_for_current_user(owner_role()).encode())
    attributes = conn.execute(
        "SELECT rolcreaterole, rolsuper FROM pg_roles WHERE rolname = current_user"
    ).fetchone()
    assert attributes == (False, False)


def test_concurrent_login_role_runs_all_succeed(
    server: str, fresh_role: Callable[[], str], conn: Conn
) -> None:
    """``vs-db login-roles`` started twice at once creates the login once, in its group.

    One follower: two runs that both wait for a third would update the same new role row
    at once, which PostgreSQL refuses for any catalog row ("tuple concurrently updated")."""
    login = LoginRole(fresh_role(), "app_rw", SecretStr(secrets.token_urlsafe(18)))

    def write(connection: Conn) -> None:
        ensure(connection, [login])

    outcomes = race(server, write, followers_count=1)
    assert outcomes == [None, None]
    assert _roles_named(conn, login.name) == 1
    member = conn.execute("SELECT pg_has_role(%s, 'app_rw', 'MEMBER')", (login.name,)).fetchone()
    assert member == (True,)


def test_parallel_migrations_of_new_databases_all_reach_head(server: str, head: str) -> None:
    """N scratch databases on one server, migrated to head at the same moment, each in its
    own process like the test workers (Alembic's context is one per process)."""
    names = [f"vibesoar_test_{secrets.token_hex(4)}" for _ in range(PARALLEL_MIGRATIONS)]
    urls = [make_url(server).set(drivername="postgresql+psycopg", database=n) for n in names]
    created: list[str] = []
    try:
        with psycopg.connect(server, autocommit=True) as admin:
            for name in names:
                admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
                created.append(name)
        rendered = [url.render_as_string(hide_password=False) for url in urls]
        with ProcessPoolExecutor(
            PARALLEL_MIGRATIONS, mp_context=multiprocessing.get_context("spawn")
        ) as pool:
            list(pool.map(upgrade, rendered))
        assert [current_revision(url) for url in rendered] == [head] * PARALLEL_MIGRATIONS
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            for name in created:
                admin.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
                )
