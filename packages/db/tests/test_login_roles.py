"""``vs-db login-roles``: non-owner logins for the processes (RLS applies to them)."""

import os
import secrets
from pathlib import Path

import psycopg
import pytest
from psycopg import errors, sql
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from vibesoar_db.login_roles import (
    APP_LOGIN,
    WORKER_LOGIN,
    LoginRole,
    LoginRoleSettings,
    MissingPasswordError,
    ensure,
    planned_roles,
)
from vibesoar_db.outbox import register_system_login


def test_passwords_are_required(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Hermetic: a password left out must not come from the environment or a local .env
    (``make .env`` copies .env.example, which sets the worker's)."""
    for name in ("APP", "WORKER", "AUDIT"):
        monkeypatch.delenv(f"VIBESOAR_{name}_DB_PASSWORD", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(MissingPasswordError, match="VIBESOAR_AUDIT_DB_PASSWORD"):
        planned_roles(
            LoginRoleSettings(
                app_db_password=SecretStr("x"),
                worker_db_password=SecretStr("w"),
                audit_db_password=None,
            )
        )
    with pytest.raises(MissingPasswordError, match="VIBESOAR_WORKER_DB_PASSWORD"):
        planned_roles(
            LoginRoleSettings(app_db_password=SecretStr("x"), audit_db_password=SecretStr("y"))
        )
    with pytest.raises(MissingPasswordError):
        planned_roles(
            LoginRoleSettings(
                app_db_password=SecretStr(""),
                worker_db_password=SecretStr("w"),
                audit_db_password=SecretStr("y"),
            )
        )
    roles = planned_roles(
        LoginRoleSettings(
            app_db_password=SecretStr("pw-app-1234"),
            worker_db_password=SecretStr("pw-worker-9012"),
            audit_db_password=SecretStr("pw-audit-5678"),
        )
    )
    assert [(r.name, r.member_of, r.system_writer) for r in roles] == [
        ("vibesoar_app", "app_rw", False),
        ("vibesoar_worker", "app_rw", True),
        ("vibesoar_audit", "audit_append", False),
    ]
    assert "pw-app-1234" not in repr(roles)
    assert "pw-worker-9012" not in repr(roles)
    assert "pw-audit-5678" not in repr(roles)


def test_roles_are_created_once_and_updated_after(
    conn: psycopg.Connection[tuple[object, ...]],
) -> None:
    """Role names are random and the transaction is rolled back: the cluster is shared.
    ``ensure`` is idempotent: run twice, it registers the system writer once."""
    suffix = secrets.token_hex(4)
    roles = [
        LoginRole(f"vs_test_app_{suffix}", "app_rw", SecretStr("local-dev-only")),
        LoginRole(
            f"vs_test_worker_{suffix}", "app_rw", SecretStr("local-dev-only"), system_writer=True
        ),
        LoginRole(f"vs_test_audit_{suffix}", "audit_append", SecretStr("local-dev-only")),
    ]
    ensure(conn, roles)
    ensure(conn, roles)

    for role in roles:
        row = conn.execute(
            "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb "
            "FROM pg_roles WHERE rolname = %s",
            (role.name,),
        ).fetchone()
        assert row == (True, False, False, False, False)
        member = conn.execute(
            "SELECT pg_has_role(%s, %s, 'MEMBER')", (role.name, role.member_of)
        ).fetchone()
        assert member == (True,)
    owner = conn.execute(
        "SELECT pg_has_role(%s, (SELECT tableowner FROM pg_tables WHERE tablename = 'tickets'),"
        " 'MEMBER')",
        (roles[0].name,),
    ).fetchone()
    assert owner == (False,)
    registered = conn.execute("SELECT login FROM outbox_system_logins ORDER BY login").fetchall()
    assert registered == [(roles[1].name,)]


def _deployed_logins(conn: psycopg.Connection[tuple[object, ...]]) -> list[LoginRole]:
    """``vs-db login-roles``' logins under their real names, in this test's transaction.

    A login missing on the shared cluster is created by :func:`ensure` and rolled back with
    the test; one that exists already (a developer's stack) is used as it is, never altered,
    and only registered in this test's database (which ``ensure`` would do as well).
    """
    planned = planned_roles(
        LoginRoleSettings(
            app_db_password=SecretStr(secrets.token_urlsafe(16)),
            worker_db_password=SecretStr(secrets.token_urlsafe(16)),
            audit_db_password=SecretStr(secrets.token_urlsafe(16)),
        )
    )
    for role in planned:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role.name,)).fetchone()
        if exists is None:
            ensure(conn, [role])
        elif role.system_writer:
            register_system_login(conn, role.name)
        row = conn.execute(
            "SELECT rolsuper, rolbypassrls, pg_has_role(%s, %s, 'MEMBER') FROM pg_roles"
            " WHERE rolname = %s",
            (role.name, role.member_of, role.name),
        ).fetchone()
        assert row == (False, False, True), role.name
    return planned


def _as_login_in_system_scope(conn: psycopg.Connection[tuple[object, ...]], login: str) -> None:
    """The login's own session (``session_user``), with no ``SET ROLE``: it writes through
    its membership of ``app_rw``, in system scope, as KNOTS' own writers set it."""
    conn.execute(sql.SQL("SET LOCAL SESSION AUTHORIZATION {}").format(sql.Identifier(login)))
    conn.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")
    assert conn.execute("SELECT session_user::text, current_user::text").fetchone() == (
        login,
        login,
    )


def _append(conn: psycopg.Connection[tuple[object, ...]], event_type: str) -> None:
    """One ticket event the way ``OutboxEvent`` writes it (no RETURNING), in a savepoint."""
    with conn.transaction():
        conn.execute(
            "INSERT INTO outbox (event_type, aggregate_type, aggregate_id, actor_id, payload)"
            " VALUES (%s, 'ticket', 'SEC-INC-60081', NULL, '{}'::jsonb)",
            (event_type,),
        )


def test_the_api_login_is_refused_a_system_kind_and_the_worker_login_appends_it(
    conn: psycopg.Connection[tuple[object, ...]],
) -> None:
    """FT-081: after ``vs-db login-roles`` only the worker's login is the system writer.
    The API's login stays unregistered; its own events in system scope stay open.

    ``SET LOCAL SESSION AUTHORIZATION`` changes ``session_user`` and needs the test server's
    login to be a superuser (the development and CI server); otherwise the test skips.
    """
    row = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user").fetchone()
    if row != (True,):
        pytest.skip("needs a superuser test server to change session_user")
    conn.execute(
        """
        INSERT INTO assignment_groups (id, name, capability)
            VALUES ('soc-l2-ft081', 'SOC L2', 'detection');
        INSERT INTO tickets (id, type, title, state, priority, classification,
                             assignment_group_id)
            VALUES ('SEC-INC-60081', 'incident', 'Contained', 'new', 'high', 'internal',
                    'soc-l2-ft081');
        """
    )
    roles = _deployed_logins(conn)
    assert [r.name for r in roles if r.system_writer] == [WORKER_LOGIN]
    registered = conn.execute("SELECT login FROM outbox_system_logins ORDER BY login").fetchall()
    assert registered == [(WORKER_LOGIN,)]

    _as_login_in_system_scope(conn, APP_LOGIN)
    for kind in ("action_run.succeeded", "playbook.completed", "detection.alert_attached"):
        with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
            _append(conn, kind)
    _append(conn, "ticket.transitioned")
    conn.execute("RESET SESSION AUTHORIZATION")

    _as_login_in_system_scope(conn, WORKER_LOGIN)
    for kind in ("action_run.succeeded", "playbook.completed", "detection.alert_attached"):
        _append(conn, kind)
    conn.execute("RESET SESSION AUTHORIZATION")


def test_a_temporary_table_never_registers_the_api_login(
    conn: psycopg.Connection[tuple[object, ...]],
) -> None:
    """FT-090, FT-R6 (migration 0046): the API's login creates a temporary
    ``outbox_system_logins``, empty or naming itself, which a table name without a schema
    would find first; the check still reads the real list and refuses the system kinds,
    whether the shadow is empty ("nothing registered yet") or names the API's login.

    Needs a superuser test server, as the test above; otherwise it skips.
    """
    row = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = session_user").fetchone()
    if row != (True,):
        pytest.skip("needs a superuser test server to change session_user")
    conn.execute(
        """
        INSERT INTO assignment_groups (id, name, capability)
            VALUES ('soc-l2-ft081', 'SOC L2', 'detection');
        INSERT INTO tickets (id, type, title, state, priority, classification,
                             assignment_group_id)
            VALUES ('SEC-INC-60081', 'incident', 'Contained', 'new', 'high', 'internal',
                    'soc-l2-ft081');
        """
    )
    _deployed_logins(conn)
    _as_login_in_system_scope(conn, APP_LOGIN)
    conn.execute("CREATE TEMPORARY TABLE outbox_system_logins (login text) ON COMMIT DROP")
    for kind in ("action_run.succeeded", "playbook.completed", "detection.alert_attached"):
        with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
            _append(conn, kind)
    conn.execute("INSERT INTO pg_temp.outbox_system_logins VALUES (%s)", (APP_LOGIN,))
    for kind in ("action_run.succeeded", "playbook.completed", "detection.alert_attached"):
        with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
            _append(conn, kind)
    conn.execute("RESET SESSION AUTHORIZATION")


LIVE_STACK_ENV = os.environ.get("KNOTS_LOGIN_STACK_ENV", "")


def _live_url(env_file: Path, user: str, password_key: str | None) -> str:
    """The stack's database (host, port, name from its owner URL) as ``user``; the password
    from the env file, never printed."""
    values = dict(
        line.split("=", 1)
        for line in env_file.read_text(encoding="utf-8").splitlines()
        if "=" in line and not line.startswith("#")
    )
    owner = make_url(values["VIBESOAR_DATABASE_URL"])
    if password_key is None:
        return owner.set(drivername="postgresql").render_as_string(hide_password=False)
    return (
        owner.set(drivername="postgresql", username=user, password=values[password_key])
    ).render_as_string(hide_password=False)


@pytest.mark.skipif(not LIVE_STACK_ENV, reason="set KNOTS_LOGIN_STACK_ENV to a stack's env file")
def test_on_a_live_stack_only_the_worker_login_appends_a_system_kind() -> None:
    """FT-081 on a running stack (opt in: ``KNOTS_LOGIN_STACK_ENV=<its env file>``): its
    logins as compose created them, each over its own password. Every append is rolled back,
    so the stack's outbox, activity and audit trail stay as they were. An ordinary event
    stays open."""
    env_file = Path(LIVE_STACK_ENV)
    with psycopg.connect(_live_url(env_file, "", None), autocommit=True) as owner:
        registered = owner.execute("SELECT login FROM outbox_system_logins").fetchall()
        assert registered == [(WORKER_LOGIN,)]
        ticket = owner.execute("SELECT id FROM tickets ORDER BY id LIMIT 1").fetchone()
        assert ticket is not None
    ticket_id = str(ticket[0])
    insert = (
        "INSERT INTO outbox (event_type, aggregate_type, aggregate_id, actor_id, payload)"
        " VALUES (%s, 'ticket', %s, NULL, '{}'::jsonb)"
    )
    kinds = ("action_run.succeeded", "playbook.completed", "detection.alert_attached")
    for login, key, accepted in (
        (APP_LOGIN, "VIBESOAR_APP_DB_PASSWORD", False),
        (WORKER_LOGIN, "VIBESOAR_WORKER_DB_PASSWORD", True),
    ):
        with psycopg.connect(_live_url(env_file, login, key), autocommit=True) as conn:
            row = conn.execute(
                "SELECT session_user::text, r.rolsuper, r.rolbypassrls,"
                " pg_has_role(session_user, 'app_rw', 'MEMBER'),"
                " pg_has_role(session_user, 'vibesoar_owner', 'MEMBER')"
                " FROM pg_roles r WHERE r.rolname = session_user"
            ).fetchone()
            assert row == (login, False, False, True, False), login
            conn.execute("SELECT set_config('vibesoar.system_scope', 'on', false)")
            for kind in kinds:
                if accepted:
                    with conn.transaction(force_rollback=True):
                        conn.execute(insert, (kind, ticket_id))
                else:
                    with (
                        pytest.raises(errors.InsufficientPrivilege, match="row-level security"),
                        conn.transaction(force_rollback=True),
                    ):
                        conn.execute(insert, (kind, ticket_id))
            with conn.transaction(force_rollback=True):
                conn.execute(insert, ("ticket.transitioned", ticket_id))
