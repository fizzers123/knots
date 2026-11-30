"""Migration 0019 (CF-001): configuration versions, their results and the switch.

The content of a version is insert-only and its compiled value is written once; the status
follows the state machine; four-eyes and the change work item hold in the database;
``config_activations`` is append-only even for the owner. Rows are written by the
bootstrap user, then each check switches to ``app_rw`` where it matters.
"""

import importlib.util
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import errors, sql

from vibesoar_contracts.config import CONFIG_STATUS_TRANSITIONS, ConfigVersionStatus
from vibesoar_db.migrate import current_revision, downgrade, upgrade
from vibesoar_db.migrations import versions

type Conn = psycopg.Connection[tuple[object, ...]]

COMMIT_1 = "9fceb02d0ae598e95dc970b74767f19372d61af8"
COMMIT_2 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
HASH = "a" * 64
OTHER_HASH = "b" * 64
V1 = "00000000-0000-4000-8000-000000000001"
V2 = "00000000-0000-4000-8000-000000000002"
CONFIG_TABLES = (
    "config_versions",
    "config_checks",
    "access_test_runs",
    "config_shadow_evaluations",
    "access_impacts",
    "config_activations",
    "config_loads",
)


def as_role(conn: Conn, role: str) -> None:
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))


@contextmanager
def refused(error: type[Exception], match: str | None = None) -> Iterator[None]:
    with pytest.raises(error, match=match):
        yield


def attempt(conn: Conn, statement: str, params: tuple[object, ...] = ()) -> None:
    """Run ``statement`` in a savepoint, so a refusal leaves the test transaction usable."""
    with conn.transaction():
        conn.execute(statement, params)


def _baseline(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO config_versions (id, domain, version, origin, content_sha256, compiled, "
        "compiled_sha256, schema_version, status, author_id, committed_at, synced_at) VALUES "
        "(%s, 'rbac', 1, 'baseline', %s, '{}'::jsonb, %s, 1, 'in_prod', 'vibesoar', now(), "
        "now())",
        (V1, HASH, HASH),
    )


def _draft(conn: Conn, version_id: str = V2, commit: str = COMMIT_1, number: int = 2) -> None:
    conn.execute(
        "INSERT INTO config_versions (id, domain, version, commit_sha, content_sha256, status, "
        "author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'rbac', %s, %s, %s, 'draft', 'admin1', '{admin1}', now(), now())",
        (version_id, number, commit, HASH),
    )


def _validate(conn: Conn, version_id: str = V2) -> None:
    conn.execute(
        "UPDATE config_versions SET status = 'validated', compiled = '{\"a\": 1}'::jsonb, "
        "compiled_sha256 = %s, schema_version = 1 WHERE id = %s",
        (OTHER_HASH, version_id),
    )


def _deploy(conn: Conn, version_id: str = V2) -> None:
    conn.execute(
        "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
        "deployed_at = now(), justification = 'HR need-to-know for Insider Risk (C14).' "
        "WHERE id = %s",
        (version_id,),
    )


def _promote(conn: Conn, version_id: str = V2, promoter: str = "admin2") -> None:
    conn.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (V1,))
    conn.execute(
        "UPDATE config_versions SET status = 'in_prod', promoted_by = %s, promoted_at = now(), "
        "restore_previous = 'allowed', wider = true, narrower = false WHERE id = %s",
        (promoter, version_id),
    )


def _migration() -> ModuleType:
    path = Path(str(versions.__path__[0])) / "0019_config.py"
    spec = importlib.util.spec_from_file_location("vibesoar_db_migration_0019", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_froze_the_contract_state_machine() -> None:
    frozen: dict[str, tuple[str, ...]] = _migration().TRANSITIONS
    live = {a.value: sorted(b.value for b in t) for a, t in CONFIG_STATUS_TRANSITIONS.items()}
    assert {a: sorted(t) for a, t in frozen.items()} == live
    assert set(live) == {s.value for s in ConfigVersionStatus}


@pytest.mark.parametrize(
    "assignment",
    [
        f"commit_sha = '{COMMIT_2}'",
        f"content_sha256 = '{OTHER_HASH}'",
        "author_id = 'admin2'",
        "contributor_ids = '{}'",
        "version = 7",
        "domain = 'rbac'",
        "origin = 'upgrade'",
        "committed_at = now()",
        "synced_at = now()",
    ],
)
def test_app_rw_cannot_update_a_content_column(conn: Conn, assignment: str) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, f"UPDATE config_versions SET {assignment} WHERE id = %s", (V2,))  # noqa: S608 - test constants, no input


@pytest.mark.parametrize(
    ("column", "value"), [("commit_sha", COMMIT_2), ("content_sha256", OTHER_HASH)]
)
def test_even_the_owner_cannot_change_the_content(conn: Conn, column: str, value: str) -> None:
    _draft(conn)
    statement = f"UPDATE config_versions SET {column} = %s WHERE id = %s"  # noqa: S608 - test constants, no input
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, statement, (value, V2))


def test_app_rw_writes_the_compiled_value_once(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    _validate(conn)
    with refused(errors.InsufficientPrivilege, match="written once"):
        attempt(
            conn,
            "UPDATE config_versions SET compiled = '{\"a\": 2}'::jsonb WHERE id = %s",
            (V2,),
        )
    with refused(errors.InsufficientPrivilege, match="written once"):
        attempt(conn, "UPDATE config_versions SET compiled_sha256 = %s WHERE id = %s", (HASH, V2))


@pytest.mark.parametrize("statement", ["DELETE FROM config_versions", "TRUNCATE config_versions"])
def test_app_rw_never_deletes_a_version(conn: Conn, statement: str) -> None:
    _baseline(conn)
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, statement)


def test_the_whole_life_cycle_as_app_rw(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    _validate(conn)
    _deploy(conn)
    _promote(conn)
    conn.execute(
        "UPDATE config_versions SET status = 'degraded', degraded_at = now() WHERE id = %s", (V2,)
    )
    conn.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (V2,))
    conn.execute(
        "UPDATE config_versions SET status = 'in_prod', restored_by = 'admin1', "
        "restored_at = now() WHERE id = %s",
        (V1,),
    )
    rows = conn.execute("SELECT version, status FROM config_versions ORDER BY version").fetchall()
    assert rows == [(1, "in_prod"), (2, "retired")]


def test_a_draft_never_skips_validation(conn: Conn) -> None:
    _draft(conn)
    with refused(errors.CheckViolation, match="never goes from draft to in_test"):
        attempt(
            conn,
            "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
            "deployed_at = now(), justification = 'HR need-to-know for Insider Risk (C14).' "
            "WHERE id = %s",
            (V2,),
        )


def test_invalid_is_final(conn: Conn) -> None:
    _draft(conn)
    conn.execute("UPDATE config_versions SET status = 'invalid' WHERE id = %s", (V2,))
    with refused(errors.CheckViolation, match="never goes from invalid"):
        attempt(conn, "UPDATE config_versions SET status = 'draft' WHERE id = %s", (V2,))


def test_a_version_never_promoted_does_not_return_to_prod(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    _validate(conn)
    conn.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (V2,))
    with refused(errors.CheckViolation, match="only a version that was in PROD"):
        attempt(
            conn,
            "UPDATE config_versions SET status = 'in_prod', restored_by = 'admin1', "
            "restored_at = now() WHERE id = %s",
            (V2,),
        )


@pytest.mark.parametrize(
    ("status", "origin"), [("in_prod", "commit"), ("in_test", "commit"), ("retired", "baseline")]
)
def test_a_version_starts_as_a_draft(conn: Conn, status: str, origin: str) -> None:
    commit = None if origin == "baseline" else COMMIT_1
    with refused(errors.CheckViolation, match="starts as a draft"):
        attempt(
            conn,
            "INSERT INTO config_versions (domain, version, origin, commit_sha, content_sha256, "
            "compiled, compiled_sha256, schema_version, status, author_id, committed_at, "
            "synced_at, deployed_by, deployed_at, justification) VALUES ('rbac', 5, %s, %s, "
            "%s, '{}'::jsonb, %s, 1, %s, 'admin1', now(), now(), 'admin1', now(), "
            "'HR need-to-know for Insider Risk (C14).')",
            (origin, commit, HASH, HASH, status),
        )


@pytest.mark.parametrize(
    "promoter", ["admin1", "rkeller", "admin3"], ids=["author", "contributor", "deployer"]
)
def test_four_eyes_holds_in_the_database(conn: Conn, promoter: str) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO config_versions (id, domain, version, commit_sha, content_sha256, status, "
        "author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'rbac', 2, %s, %s, 'draft', 'admin1', '{admin1,rkeller}', now(), now())",
        (V2, COMMIT_1, HASH),
    )
    _validate(conn)
    conn.execute(
        "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin3', "
        "deployed_at = now(), justification = 'HR need-to-know for Insider Risk (C14).' "
        "WHERE id = %s",
        (V2,),
    )
    conn.execute("UPDATE config_versions SET status = 'retired' WHERE id = %s", (V1,))
    with refused(errors.CheckViolation, match="four_eyes"):
        attempt(
            conn,
            "UPDATE config_versions SET status = 'in_prod', promoted_by = %s, "
            "promoted_at = now() WHERE id = %s",
            (promoter, V2),
        )


@pytest.mark.parametrize(
    "justification",
    [
        "Too short.",
        "  HR need-to-know for Insider Risk  ",
        "Line one of it\nand line two",
        "x" * 2001,
    ],
)
def test_the_justification_is_plain_text(conn: Conn, justification: str) -> None:
    _draft(conn)
    _validate(conn)
    with refused(errors.CheckViolation, match="justification_is_plain_text"):
        attempt(
            conn,
            "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
            "deployed_at = now(), justification = %s WHERE id = %s",
            (justification, V2),
        )


def test_a_version_in_test_has_a_justification(conn: Conn) -> None:
    _draft(conn)
    _validate(conn)
    with refused(errors.CheckViolation, match="deployed_with_justification"):
        attempt(
            conn,
            "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
            "deployed_at = now() WHERE id = %s",
            (V2,),
        )


def test_a_recorded_promotion_never_changes(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    _validate(conn)
    _deploy(conn)
    _promote(conn)
    with refused(errors.InsufficientPrivilege, match="promotion never changes"):
        attempt(
            conn,
            "UPDATE config_versions SET restore_previous = 'blocked' WHERE id = %s",
            (V2,),
        )


def test_at_most_one_version_in_prod_per_domain(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    _validate(conn)
    _deploy(conn)
    with refused(errors.UniqueViolation, match="one_in_prod"):
        attempt(
            conn,
            "UPDATE config_versions SET status = 'in_prod', promoted_by = 'admin2', "
            "promoted_at = now() WHERE id = %s",
            (V2,),
        )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE config_activations SET activated_by = 'admin1'",
        "UPDATE config_activations SET kind = 'rollback'",
        "DELETE FROM config_activations",
        "TRUNCATE config_activations",
    ],
)
def test_app_rw_cannot_touch_an_activation(conn: Conn, statement: str) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO config_activations (domain, version_id, kind, activated_by) "
        "VALUES ('rbac', %s, 'baseline', 'vibesoar')",
        (V1,),
    )
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, statement)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE config_activations SET activated_by = 'admin1'",
        "DELETE FROM config_activations",
        "TRUNCATE config_activations",
    ],
)
def test_even_the_owner_cannot_rewrite_the_activations(conn: Conn, statement: str) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO config_activations (domain, version_id, kind, activated_by) "
        "VALUES ('rbac', %s, 'baseline', 'vibesoar')",
        (V1,),
    )
    with refused(errors.InsufficientPrivilege, match="config_activations is append-only"):
        attempt(conn, statement)


def test_app_rw_appends_activations(conn: Conn) -> None:
    _baseline(conn)
    as_role(conn, "app_rw")
    conn.execute(
        "INSERT INTO config_activations (domain, version_id, kind, activated_by) "
        "VALUES ('rbac', %s, 'baseline', 'vibesoar')",
        (V1,),
    )
    assert conn.execute("SELECT count(*) FROM config_activations").fetchone() == (1,)


@pytest.mark.parametrize(
    ("table", "statement"),
    [
        ("config_checks", "UPDATE config_checks SET passed = false, failure_count = 1"),
        ("config_checks", "DELETE FROM config_checks"),
        ("access_impacts", "UPDATE access_impacts SET people_gaining = 0"),
        ("access_impacts", "DELETE FROM access_impacts"),
    ],
)
def test_checks_and_impacts_are_insert_only(conn: Conn, table: str, statement: str) -> None:
    _baseline(conn)
    _draft(conn)
    conn.execute(
        "INSERT INTO config_checks (version_id, kind, passed, compiled_sha256) "
        "VALUES (%s, 'guardrails', true, %s)",
        (V2, HASH),
    )
    conn.execute(
        "INSERT INTO access_impacts (version_id, against_version_id, directory_synced_at, "
        "report, report_sha256, people_gaining, people_losing, wider, narrower) VALUES "
        "(%s, %s, now(), '{}'::jsonb, %s, 1, 0, true, false)",
        (V2, V1, HASH),
    )
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege, match=table):
        attempt(conn, statement)


def test_a_finished_access_test_run_never_changes(conn: Conn) -> None:
    _draft(conn)
    as_role(conn, "app_rw")
    run = conn.execute(
        "INSERT INTO access_test_runs (version_id, environment, status, compiled_sha256, "
        "suite_sha256, requested_by, started_at) VALUES (%s, 'TEST', 'running', %s, %s, "
        "'admin1', now()) RETURNING id",
        (V2, HASH, HASH),
    ).fetchone()
    assert run is not None
    conn.execute(
        "UPDATE access_test_runs SET status = 'passed', finished_at = now(), cases_total = 61, "
        "cases_passed = 61 WHERE id = %s",
        (run[0],),
    )
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, "UPDATE access_test_runs SET cases_passed = 60 WHERE id = %s", (run[0],))
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE access_test_runs SET compiled_sha256 = %s", (OTHER_HASH,))


def test_shadow_counts_only_grow_and_end_once(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    row = conn.execute(
        "INSERT INTO config_shadow_evaluations (version_id, prod_version_id, status, "
        "started_at) VALUES (%s, %s, 'running', now()) RETURNING id",
        (V2, V1),
    ).fetchone()
    assert row is not None
    conn.execute("UPDATE config_shadow_evaluations SET same = 10, newly_allowed = 2")
    with refused(errors.CheckViolation, match="never go down"):
        attempt(conn, "UPDATE config_shadow_evaluations SET same = 9")
    conn.execute("UPDATE config_shadow_evaluations SET status = 'completed', ended_at = now()")
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, "UPDATE config_shadow_evaluations SET same = 11")


def test_a_process_load_only_moves_last_seen(conn: Conn) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO config_loads (process_instance, process_kind, domain, version_id, status, "
        "loaded_at, last_seen_at) VALUES ('api:knots-api-1:7', 'api', 'rbac', %s, 'loaded', "
        "now(), now())",
        (V1,),
    )
    as_role(conn, "app_rw")
    conn.execute("UPDATE config_loads SET last_seen_at = now() + interval '5 seconds'")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE config_loads SET status = 'refused', refusal = 'hash_mismatch'")


def test_owner_approvals_of_a_config_version(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name) VALUES ('admin1', 'A'), ('sbrunner', 'S. Brunner')"
    )
    conn.execute(
        "INSERT INTO approvals (subject_type, subject_id, requested_by, approver_id, decision, "
        "decided_at) VALUES ('config_version', %s, 'admin1', 'sbrunner', 'approve', now())",
        (V2,),
    )


def test_directory_facts_and_policy_versions(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name, clearance, group_ids, groups_synced_at) "
        "VALUES ('sbrunner', 'S. Brunner', 'confidential', '{ciso-office}', now())"
    )
    conn.execute("INSERT INTO assignment_groups VALUES ('cfg-soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id, policy_version) VALUES "
        "('SEC-INC-0991', 'incident', 'a', 'new', 'low', 'internal', 'cfg-soc', 'code')"
    )
    conn.execute(
        "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, idempotency_key, "
        "policy_version) VALUES ('defender.isolate', 'SEC-INC-0991', 'pending', 'sbrunner', "
        "'cfg-k1', '2')"
    )
    with refused(errors.CheckViolation, match="user_clearance"):
        attempt(conn, "UPDATE users SET clearance = 'secret' WHERE id = 'sbrunner'")
    with refused(errors.CheckViolation, match="policy_version_format"):
        attempt(conn, "UPDATE tickets SET policy_version = 'Robert''); DROP'")
    with refused(errors.CheckViolation, match="policy_version_format"):
        attempt(conn, "UPDATE action_runs SET policy_version = ''")


def test_0019_downgrades_and_upgrades_again(database_url: str, head: str) -> None:
    dsn = database_url.replace("postgresql+psycopg://", "postgresql://")
    downgrade("0018", database_url)
    try:
        assert current_revision(database_url) == "0018"
        with psycopg.connect(dsn) as conn:
            present = conn.execute(
                "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename = ANY(%s)",
                (list(CONFIG_TABLES),),
            ).fetchone()
            assert present == (0,)
            columns = conn.execute(
                "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' "
                "AND column_name IN ('clearance', 'group_ids', 'groups_synced_at', "
                "'policy_version')"
            ).fetchone()
            assert columns == (0,)
    finally:
        upgrade(database_url)
    assert current_revision(database_url) == head
    with psycopg.connect(dsn) as conn:
        present = conn.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY(%s)",
            (list(CONFIG_TABLES),),
        ).fetchone()
        assert present == (len(CONFIG_TABLES),)
