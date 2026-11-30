"""Migration 0018 (GP-011): ``topology_counts()``, counts across row level security without
system scope, like ``signal_stats()``. The session database is shared by the db tests, so
the rows here have their own ids and the assertions compare what they add."""

import psycopg
import pytest
from psycopg import errors, sql

type Conn = psycopg.Connection[tuple[object, ...]]
type Key = tuple[object, object, object, object]
type Counts = dict[Key, tuple[int, int]]

SIGNATURE = "topology_counts(timestamptz)"
USER = "gp011-rk"
RUN = "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, idempotency_key, "
RUN += "created_at, finished_at) VALUES ('gp011.isolate', %s, %s, 'gp011-rk', %s, "
RUN += "now() - %s::interval, now() - %s::interval)"


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


def person_scope(conn: Conn, clearance: str = "internal") -> None:
    """A platform admin's scope as ``vibesoar_api.authz.apply_row_security`` sets it."""
    conn.execute(
        "SELECT set_config('vibesoar.max_classification', %s, true), "
        "set_config('vibesoar.ticket_grants', '', true), "
        "set_config('vibesoar.system_scope', '', true)",
        (clearance,),
    )


def counts(conn: Conn) -> Counts:
    rows = conn.execute(
        "SELECT metric, key, sub, status, recent, total FROM topology_counts("
        "now() - interval '24 hours')"
    ).fetchall()
    return {(m, k, s, st): (int(str(r)), int(str(t))) for m, k, s, st, r, t in rows}


def delta(after: Counts, before: Counts) -> Counts:
    out: Counts = {}
    for key, (recent, total) in after.items():
        old = before.get(key, (0, 0))
        if (recent, total) != old:
            out[key] = (recent - old[0], total - old[1])
    return out


@pytest.fixture
def baseline(conn: Conn) -> Counts:
    """The counts before this test's rows, as app_rw (then back to the superuser)."""
    as_role(conn, "app_rw")
    found = counts(conn)
    conn.execute("RESET ROLE")
    return found


@pytest.fixture
def world(conn: Conn, baseline: Counts) -> Conn:
    """Three real work items (one cid), one canary item, runs and context on them."""
    conn.execute("INSERT INTO users (id, display_name, roles) VALUES (%s, 'R. K.', '{}')", (USER,))
    conn.execute("INSERT INTO assignment_groups VALUES ('gp011-soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES "
        "('SEC-INC-7701', 'incident', 'secret a', 'new', 'high', 'confidential', 'gp011-soc'), "
        "('SEC-INC-7702', 'incident', 'secret b', 'new', 'high', 'cid', 'gp011-soc'), "
        "('FW-REQ-7703', 'firewall_request', 'c', 'open', 'low', 'internal', 'gp011-soc'), "
        "('SEC-INC-7704', 'incident', 'canary', 'new', 'low', 'internal', 'gp011-soc')"
    )
    conn.execute("INSERT INTO ticket_tags (ticket_id, tag_id) VALUES ('SEC-INC-7704', 'testing')")
    conn.execute(RUN, ("SEC-INC-7701", "succeeded", "gp011-k1", "1 hour", "59 minutes"))
    conn.execute(RUN, ("SEC-INC-7702", "failed", "gp011-k2", "3 days", "3 days"))
    conn.execute(RUN, ("SEC-INC-7704", "succeeded", "gp011-k4", "1 minute", "1 minute"))
    conn.execute(
        "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, idempotency_key) "
        "VALUES ('gp011.isolate', 'SEC-INC-7701', 'waiting_for_approval', %s, 'gp011-k3')",
        (USER,),
    )
    conn.execute(
        "INSERT INTO automation_rules (id, name, trigger, playbook_id, requires_approval) "
        "VALUES ('gp011-r1', 'R1', '{\"kind\": \"ticket_created\"}', 'pb', false)"
    )
    conn.execute(
        "INSERT INTO automation_runs (rule_id, triggered_at, trigger_ref, ticket_id, status) "
        "VALUES ('gp011-r1', now() - interval '1 hour', 't', 'SEC-INC-7702', 'skipped'), "
        "('gp011-r1', now() - interval '2 days', 't', NULL, 'skipped'), "
        "('gp011-r1', now(), 't', 'SEC-INC-7704', 'skipped')"
    )
    conn.execute(
        "INSERT INTO context_sections (ticket_id, kind, status, source, fetched_at) VALUES "
        "('SEC-INC-7701', 'endpoint', 'ok', 'gp011-edr', now() - interval '5 minutes'), "
        "('SEC-INC-7702', 'endpoint', 'degraded', 'gp011-edr', now()), "
        "('FW-REQ-7703', 'network', 'unavailable', 'gp011-fw', now()), "
        "('SEC-INC-7704', 'endpoint', 'ok', 'gp011-edr', now())"
    )
    return conn


def _visible(conn: Conn) -> tuple[object, ...] | None:
    return conn.execute(
        "SELECT (SELECT count(*) FROM tickets WHERE id LIKE %s), "
        "(SELECT count(*) FROM action_runs WHERE action_id = 'gp011.isolate')",
        ("%-77%",),
    ).fetchone()


def test_a_platform_admin_gets_every_count_and_no_row(world: Conn, baseline: Counts) -> None:
    """Row level security hides the confidential and cid work items and their runs; the
    function counts them all, and the canary item and what ran on it count nowhere. The
    function leaves nothing behind, the caller's scope is unchanged, and the setting gives
    app_rw nothing."""
    as_role(world, "app_rw")
    person_scope(world, "internal")
    assert _visible(world) == (2, 1)
    assert delta(counts(world), baseline) == {
        ("action_runs", "gp011.isolate", None, "failed"): (0, 1),
        ("action_runs", "gp011.isolate", None, "succeeded"): (1, 1),
        ("automation_runs", None, None, None): (1, 2),
        ("context", "gp011-edr", "endpoint", "degraded"): (1, 1),
        ("context", "gp011-edr", "endpoint", "ok"): (1, 1),
        ("work_items", "firewall_request", None, None): (0, 1),
        ("work_items", "incident", None, None): (0, 2),
    }
    flag = world.execute("SELECT current_setting('vibesoar.topology_counts', true)").fetchone()
    assert flag == ("",)
    scope = world.execute("SELECT current_setting('vibesoar.system_scope', true)").fetchone()
    assert scope == ("",)
    world.execute("SELECT set_config('vibesoar.topology_counts', 'on', true)")
    assert _visible(world) == (2, 1)


def test_is_security_definer_with_a_fixed_search_path(conn: Conn) -> None:
    row = conn.execute(
        "SELECT prosecdef, provolatile, proconfig, pg_get_userbyid(proowner) FROM pg_proc "
        "WHERE proname = 'topology_counts'"
    ).fetchone()
    assert row == (True, "v", ["search_path=public, pg_temp"], "vibesoar_owner")


def test_only_app_rw_may_execute_it(conn: Conn) -> None:
    grantees = conn.execute(
        "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END "
        "FROM pg_proc p, aclexplode(p.proacl) a WHERE p.proname = 'topology_counts'"
    ).fetchall()
    assert ("PUBLIC",) not in grantees
    assert ("app_rw",) in grantees
    for role, allowed in (("app_rw", True), ("readonly", False), ("audit_append", False)):
        granted = conn.execute(
            "SELECT has_function_privilege(%s, %s, 'EXECUTE')", (role, SIGNATURE)
        ).fetchone()
        assert granted == (allowed,), role


def test_readonly_cannot_call_it(conn: Conn) -> None:
    as_role(conn, "readonly")
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute("SELECT * FROM topology_counts(now())")


def test_since_is_required(conn: Conn) -> None:
    as_role(conn, "app_rw")
    with pytest.raises(errors.InvalidParameterValue):
        conn.execute("SELECT * FROM topology_counts(NULL)")
