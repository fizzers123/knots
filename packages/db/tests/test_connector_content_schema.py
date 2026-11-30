"""Migration 0020 (CN-001): connector versions, their results and the switch.

The content of a version is insert-only and its compiled definition is written once; the
status follows the state machine; four-eyes, the change work item and the owner approval of
action changes hold in the database; ``connector_activations`` is append-only even for the
owner, and the person who stopped a connector never resumes it. Rows are written by the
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

from vibesoar_contracts.connector_content import (
    CODE_CONNECTORS,
    CONNECTOR_STATUS_TRANSITIONS,
    ConnectorVersionStatus,
)
from vibesoar_db.migrate import current_revision, downgrade, upgrade
from vibesoar_db.migrations import versions

type Conn = psycopg.Connection[tuple[object, ...]]

COMMIT_1 = "5f0c6a7e1b2d3c4f5a6b7c8d9e0f1a2b3c4d5e6f"
COMMIT_2 = "6a1d7b8f2c3e4d5a6b7c8d9e0f1a2b3c4d5e6f70"
HASH = "a" * 64
OTHER_HASH = "b" * 64
V1 = "00000000-0000-4000-8000-0000000000c1"
V2 = "00000000-0000-4000-8000-0000000000c2"
CONNECTOR_TABLES = (
    "connector_versions",
    "connector_checks",
    "connector_test_runs",
    "connector_scenario_runs",
    "connector_shadow_runs",
    "connector_activations",
    "connector_loads",
)
ACTION_RUN_COLUMNS = (
    "planned_connector_version",
    "connector_version",
    "implementation",
    "content_sha256",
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
        "INSERT INTO connector_versions (id, connector_id, version, origin, content_sha256, "
        "compiled, compiled_sha256, script_hashes, schema_version, reads_changed, "
        "actions_changed, owner_approval_required, status, author_id, committed_at, "
        "synced_at) VALUES (%s, 'defender-xdr', 1, 'baseline', %s, '{}'::jsonb, %s, "
        "'[]'::jsonb, 1, false, false, false, 'in_prod', 'vibesoar', now(), now())",
        (V1, HASH, HASH),
    )


def _draft(conn: Conn, version_id: str = V2, commit: str = COMMIT_1, number: int = 2) -> None:
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, commit_sha, content_sha256, "
        "status, author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'defender-xdr', %s, %s, %s, 'draft', 'admin1', '{admin1}', now(), now())",
        (version_id, number, commit, HASH),
    )


def _validate(
    conn: Conn, version_id: str = V2, *, actions_changed: bool = False, owner: bool = False
) -> None:
    conn.execute(
        "UPDATE connector_versions SET status = 'validated', compiled = '{\"a\": 1}'::jsonb, "
        "compiled_sha256 = %s, script_hashes = '[]'::jsonb, schema_version = 1, "
        "reads_changed = true, actions_changed = %s, owner_approval_required = %s "
        "WHERE id = %s",
        (OTHER_HASH, actions_changed, owner, version_id),
    )


def _deploy(conn: Conn, version_id: str = V2) -> None:
    conn.execute(
        "UPDATE connector_versions SET status = 'in_test', deployed_by = 'admin1', "
        "deployed_at = now(), justification = 'Defender XDR in the native Graph shape (K16).' "
        "WHERE id = %s",
        (version_id,),
    )


def _promote(conn: Conn, version_id: str = V2, promoter: str = "admin2") -> None:
    conn.execute("UPDATE connector_versions SET status = 'retired' WHERE id = %s", (V1,))
    conn.execute(
        "UPDATE connector_versions SET status = 'in_prod', promoted_by = %s, "
        "promoted_at = now(), restore_previous = 'allowed' WHERE id = %s",
        (promoter, version_id),
    )


def _stop(conn: Conn, by: str = "pfrei") -> str:
    row = conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, kind, activated_by, "
        "reason) VALUES ('defender-xdr', %s, 'stop', %s, 'tenant mix-up') RETURNING id",
        (V1, by),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _resume(conn: Conn, stop_id: str, by: str) -> None:
    conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, kind, "
        "ends_activation_id, activated_by, reason) VALUES ('defender-xdr', %s, 'resume', %s, "
        "%s, 'fixed')",
        (V1, stop_id, by),
    )


def _migration() -> ModuleType:
    path = Path(str(versions.__path__[0])) / "0020_connector_content.py"
    spec = importlib.util.spec_from_file_location("vibesoar_db_migration_0020", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_froze_the_contract_state_machine_and_code_connectors() -> None:
    migration = _migration()
    frozen: dict[str, tuple[str, ...]] = migration.TRANSITIONS
    live = {a.value: sorted(b.value for b in t) for a, t in CONNECTOR_STATUS_TRANSITIONS.items()}
    assert {a: sorted(t) for a, t in frozen.items()} == live
    assert set(live) == {s.value for s in ConnectorVersionStatus}
    assert set(migration.CODE_CONNECTORS) == CODE_CONNECTORS


@pytest.mark.parametrize(
    "assignment",
    [
        f"commit_sha = '{COMMIT_2}'",
        f"content_sha256 = '{OTHER_HASH}'",
        "author_id = 'admin2'",
        "contributor_ids = '{}'",
        "version = 7",
        "connector_id = 'tenable'",
        "origin = 'upgrade'",
        "committed_at = now()",
        "synced_at = now()",
        "created_at = now()",
    ],
)
def test_app_rw_cannot_update_a_content_column(conn: Conn, assignment: str) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, f"UPDATE connector_versions SET {assignment} WHERE id = %s", (V2,))  # noqa: S608 - test constants, no input


@pytest.mark.parametrize(
    ("column", "value"),
    [("commit_sha", COMMIT_2), ("content_sha256", OTHER_HASH), ("author_id", "admin2")],
)
def test_even_the_owner_cannot_change_the_content(conn: Conn, column: str, value: str) -> None:
    _draft(conn)
    statement = f"UPDATE connector_versions SET {column} = %s WHERE id = %s"  # noqa: S608 - test constants, no input
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, statement, (value, V2))


@pytest.mark.parametrize(
    "assignment",
    [
        "compiled = '{\"a\": 2}'::jsonb",
        f"compiled_sha256 = '{HASH}'",
        f'script_hashes = \'[{{"actionId": "endpoint.isolate", "sha256": "{HASH}"}}]\'',
        "schema_version = 2",
        "reads_changed = false",
        "actions_changed = true, owner_approval_required = true",
        "owner_approval_required = true",
    ],
)
def test_app_rw_writes_the_compiled_definition_once(conn: Conn, assignment: str) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    _validate(conn)
    with refused(errors.InsufficientPrivilege, match="written once"):
        attempt(conn, f"UPDATE connector_versions SET {assignment} WHERE id = %s", (V2,))  # noqa: S608 - test constants, no input


@pytest.mark.parametrize(
    "statement", ["DELETE FROM connector_versions", "TRUNCATE connector_versions CASCADE"]
)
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
        "UPDATE connector_versions SET status = 'degraded', degraded_at = now() WHERE id = %s",
        (V2,),
    )
    conn.execute("UPDATE connector_versions SET status = 'retired' WHERE id = %s", (V2,))
    conn.execute(
        "UPDATE connector_versions SET status = 'in_prod', restored_by = 'admin1', "
        "restored_at = now() WHERE id = %s",
        (V1,),
    )
    rows = conn.execute(
        "SELECT version, status FROM connector_versions ORDER BY version"
    ).fetchall()
    assert rows == [(1, "in_prod"), (2, "retired")]


def test_a_draft_never_skips_validation(conn: Conn) -> None:
    _draft(conn)
    with refused(errors.CheckViolation, match="never goes from draft to in_test"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'in_test', deployed_by = 'admin1', "
            "deployed_at = now(), justification = 'Defender XDR in the native Graph shape (K16).' "
            "WHERE id = %s",
            (V2,),
        )


def test_invalid_is_final(conn: Conn) -> None:
    _draft(conn)
    conn.execute("UPDATE connector_versions SET status = 'invalid' WHERE id = %s", (V2,))
    with refused(errors.CheckViolation, match="never goes from invalid"):
        attempt(conn, "UPDATE connector_versions SET status = 'draft' WHERE id = %s", (V2,))


def test_a_version_never_promoted_does_not_return_to_prod(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    _validate(conn)
    conn.execute("UPDATE connector_versions SET status = 'retired' WHERE id = %s", (V2,))
    with refused(errors.CheckViolation, match="only a version that was in PROD"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'in_prod', restored_by = 'admin1', "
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
            "INSERT INTO connector_versions (connector_id, version, origin, commit_sha, "
            "content_sha256, compiled, compiled_sha256, script_hashes, schema_version, status, "
            "author_id, committed_at, synced_at, deployed_by, deployed_at, justification) "
            "VALUES ('defender-xdr', 5, %s, %s, %s, '{}'::jsonb, %s, '[]'::jsonb, 1, %s, "
            "'admin1', now(), now(), 'admin1', now(), "
            "'Defender XDR in the native Graph shape (K16).')",
            (origin, commit, HASH, HASH, status),
        )


@pytest.mark.parametrize(
    "promoter", ["admin1", "rkeller", "admin3"], ids=["author", "contributor", "deployer"]
)
def test_four_eyes_holds_in_the_database(conn: Conn, promoter: str) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, commit_sha, content_sha256, "
        "status, author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'defender-xdr', 2, %s, %s, 'draft', 'admin1', '{admin1,rkeller}', now(), now())",
        (V2, COMMIT_1, HASH),
    )
    _validate(conn)
    conn.execute(
        "UPDATE connector_versions SET status = 'in_test', deployed_by = 'admin3', "
        "deployed_at = now(), justification = 'Defender XDR in the native Graph shape (K16).' "
        "WHERE id = %s",
        (V2,),
    )
    conn.execute("UPDATE connector_versions SET status = 'retired' WHERE id = %s", (V1,))
    with refused(errors.CheckViolation, match="four_eyes"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'in_prod', promoted_by = %s, "
            "promoted_at = now() WHERE id = %s",
            (promoter, V2),
        )


@pytest.mark.parametrize(
    "justification",
    [
        "Too short.",
        " Defender XDR in the native shape ",
        "A bell\u0007 rings in this text",
        "x" * 2001,
    ],
)
def test_the_justification_is_plain_text(conn: Conn, justification: str) -> None:
    _draft(conn)
    _validate(conn)
    with refused(errors.CheckViolation, match="justification_is_plain_text"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'in_test', deployed_by = 'admin1', "
            "deployed_at = now(), justification = %s WHERE id = %s",
            (justification, V2),
        )


def test_a_version_in_test_has_a_justification(conn: Conn) -> None:
    _draft(conn)
    _validate(conn)
    with refused(errors.CheckViolation, match="deployed_with_justification"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'in_test', deployed_by = 'admin1', "
            "deployed_at = now() WHERE id = %s",
            (V2,),
        )


def test_an_action_change_always_needs_the_owner_approval(conn: Conn) -> None:
    _draft(conn)
    with refused(errors.CheckViolation, match="action_change_needs_owner"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'validated', compiled = '{}'::jsonb, "
            "compiled_sha256 = %s, script_hashes = '[]'::jsonb, schema_version = 1, "
            "reads_changed = false, actions_changed = true, owner_approval_required = false "
            "WHERE id = %s",
            (OTHER_HASH, V2),
        )
    _validate(conn, actions_changed=True, owner=True)


def test_the_baseline_changes_nothing(conn: Conn) -> None:
    with refused(errors.CheckViolation, match="baseline_changes_nothing"):
        attempt(
            conn,
            "INSERT INTO connector_versions (connector_id, version, origin, content_sha256, "
            "compiled, compiled_sha256, script_hashes, schema_version, reads_changed, "
            "actions_changed, owner_approval_required, status, author_id, committed_at, "
            "synced_at) VALUES ('defender-xdr', 1, 'baseline', %s, '{}'::jsonb, %s, "
            "'[]'::jsonb, 1, true, false, false, 'in_prod', 'vibesoar', now(), now())",
            (HASH, HASH),
        )


@pytest.mark.parametrize("connector", sorted(CODE_CONNECTORS))
def test_a_code_connector_has_no_definition(conn: Conn, connector: str) -> None:
    with refused(errors.CheckViolation, match="not_a_code_connector"):
        attempt(
            conn,
            "INSERT INTO connector_versions (connector_id, version, commit_sha, content_sha256, "
            "status, author_id, committed_at, synced_at) VALUES "
            "(%s, 1, %s, %s, 'draft', 'admin1', now(), now())",
            (connector, COMMIT_1, HASH),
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
            "UPDATE connector_versions SET restore_previous = 'blocked' WHERE id = %s",
            (V2,),
        )


def test_at_most_one_version_in_prod_per_connector(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    _validate(conn)
    _deploy(conn)
    with refused(errors.UniqueViolation, match="one_in_prod"):
        attempt(
            conn,
            "UPDATE connector_versions SET status = 'in_prod', promoted_by = 'admin2', "
            "promoted_at = now() WHERE id = %s",
            (V2,),
        )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE connector_activations SET activated_by = 'admin1'",
        "UPDATE connector_activations SET kind = 'rollback'",
        "DELETE FROM connector_activations",
        "TRUNCATE connector_activations",
    ],
)
def test_app_rw_cannot_touch_an_activation(conn: Conn, statement: str) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, kind, activated_by) "
        "VALUES ('defender-xdr', %s, 'baseline', 'vibesoar')",
        (V1,),
    )
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, statement)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE connector_activations SET activated_by = 'admin1'",
        "DELETE FROM connector_activations",
        "TRUNCATE connector_activations",
    ],
)
def test_even_the_owner_cannot_rewrite_the_activations(conn: Conn, statement: str) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, kind, activated_by) "
        "VALUES ('defender-xdr', %s, 'baseline', 'vibesoar')",
        (V1,),
    )
    with refused(errors.InsufficientPrivilege, match="connector_activations is append-only"):
        attempt(conn, statement)


def test_app_rw_appends_activations_and_stops(conn: Conn) -> None:
    _baseline(conn)
    as_role(conn, "app_rw")
    conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, kind, activated_by) "
        "VALUES ('defender-xdr', %s, 'baseline', 'vibesoar')",
        (V1,),
    )
    stop = _stop(conn)
    _resume(conn, stop, by="admin2")
    kinds = conn.execute(
        "SELECT kind FROM connector_activations ORDER BY activated_at, kind"
    ).fetchall()
    assert sorted(str(k) for (k,) in kinds) == ["baseline", "resume", "stop"]


def test_who_stopped_a_connector_never_resumes_it(conn: Conn) -> None:
    _baseline(conn)
    as_role(conn, "app_rw")
    stop = _stop(conn, by="pfrei")
    with refused(errors.CheckViolation, match="does not resume it"):
        attempt(
            conn,
            "INSERT INTO connector_activations (connector_id, version_id, kind, "
            "ends_activation_id, activated_by, reason) VALUES ('defender-xdr', %s, 'resume', "
            "%s, 'pfrei', 'fixed')",
            (V1, stop),
        )


def test_a_stop_is_resumed_once_and_only_a_stop(conn: Conn) -> None:
    _baseline(conn)
    as_role(conn, "app_rw")
    stop = _stop(conn)
    _resume(conn, stop, by="admin2")
    with refused(errors.UniqueViolation, match="resumed once"):
        attempt(
            conn,
            "INSERT INTO connector_activations (connector_id, version_id, kind, "
            "ends_activation_id, activated_by, reason) VALUES ('defender-xdr', %s, 'resume', "
            "%s, 'admin3', 'again')",
            (V1, stop),
        )
    baseline = conn.execute(
        "INSERT INTO connector_activations (connector_id, version_id, kind, activated_by) "
        "VALUES ('defender-xdr', %s, 'baseline', 'vibesoar') RETURNING id",
        (V1,),
    ).fetchone()
    assert baseline is not None
    with refused(errors.CheckViolation, match="ends a stop"):
        attempt(
            conn,
            "INSERT INTO connector_activations (connector_id, version_id, kind, "
            "ends_activation_id, activated_by, reason) VALUES ('defender-xdr', %s, 'resume', "
            "%s, 'admin3', 'not a stop')",
            (V1, baseline[0]),
        )


@pytest.mark.parametrize(
    ("kind", "by", "reason"),
    [("stop", "pfrei", None), ("stop", "pfrei", ""), ("break_glass", "admin1", None)],
)
def test_a_stop_and_break_glass_name_their_reason(
    conn: Conn, kind: str, by: str, reason: str | None
) -> None:
    _baseline(conn)
    _draft(conn)
    previous = V2 if kind == "break_glass" else None
    with refused(errors.CheckViolation, match="reason_when_required"):
        attempt(
            conn,
            "INSERT INTO connector_activations (connector_id, version_id, from_version_id, "
            "kind, activated_by, reason) VALUES ('defender-xdr', %s, %s, %s, %s, %s)",
            (V1, previous, kind, by, reason),
        )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE connector_checks SET passed = false, failure_count = 1",
        "DELETE FROM connector_checks",
    ],
)
def test_checks_are_insert_only(conn: Conn, statement: str) -> None:
    _draft(conn)
    conn.execute(
        "INSERT INTO connector_checks (version_id, kind, passed, compiled_sha256) "
        "VALUES (%s, 'guardrails', true, %s)",
        (V2, HASH),
    )
    as_role(conn, "app_rw")
    with refused(errors.InsufficientPrivilege, match="connector_checks"):
        attempt(conn, statement)


def test_a_finished_test_run_never_changes(conn: Conn) -> None:
    _draft(conn)
    as_role(conn, "app_rw")
    run = conn.execute(
        "INSERT INTO connector_test_runs (version_id, environment, status, compiled_sha256, "
        "requested_by, started_at) VALUES (%s, 'TEST', 'running', %s, 'admin1', now()) "
        "RETURNING id",
        (V2, HASH),
    ).fetchone()
    assert run is not None
    with refused(errors.CheckViolation, match="passed_is_clean"):
        attempt(
            conn,
            "UPDATE connector_test_runs SET status = 'passed', finished_at = now(), "
            "tests_total = 14, tests_passed = 14, script_coverage_percent = 98.5 WHERE id = %s",
            (run[0],),
        )
    conn.execute(
        "UPDATE connector_test_runs SET status = 'passed', finished_at = now(), "
        "tests_total = 14, tests_passed = 14 WHERE id = %s",
        (run[0],),
    )
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, "UPDATE connector_test_runs SET tests_passed = 13 WHERE id = %s", (run[0],))
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE connector_test_runs SET compiled_sha256 = %s", (OTHER_HASH,))


def test_a_finished_scenario_run_never_changes(conn: Conn) -> None:
    _draft(conn)
    as_role(conn, "app_rw")
    run = conn.execute(
        'INSERT INTO connector_scenario_runs (version_id, commit_sha, "check", request_names, '
        "status, requested_by, started_at) VALUES (%s, %s, 'read_purity', '{query}', "
        "'running', 'admin1', now()) RETURNING id",
        (V2, COMMIT_1),
    ).fetchone()
    assert run is not None
    with refused(errors.CheckViolation, match="failures_match_status"):
        attempt(
            conn,
            "UPDATE connector_scenario_runs SET status = 'failed', finished_at = now() "
            "WHERE id = %s",
            (run[0],),
        )
    conn.execute(
        "UPDATE connector_scenario_runs SET status = 'failed', finished_at = now(), "
        'failures = \'[{"expectationId": "query-is-pure", "reason": "state_changed"}]\' '
        "WHERE id = %s",
        (run[0],),
    )
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(
            conn,
            "UPDATE connector_scenario_runs SET status = 'passed', failures = '[]' WHERE id = %s",
            (run[0],),
        )
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE connector_scenario_runs SET request_names = '{}'")


def test_an_author_scenario_names_its_scenario(conn: Conn) -> None:
    _draft(conn)
    with refused(errors.CheckViolation, match="author_names_scenario"):
        attempt(
            conn,
            'INSERT INTO connector_scenario_runs (version_id, commit_sha, "check", status, '
            "requested_by, started_at) VALUES (%s, %s, 'author_scenario', 'running', 'admin1', "
            "now())",
            (V2, COMMIT_1),
        )


def test_shadow_counts_only_grow_and_end_once(conn: Conn) -> None:
    _baseline(conn)
    _draft(conn)
    as_role(conn, "app_rw")
    row = conn.execute(
        "INSERT INTO connector_shadow_runs (version_id, prod_version_id, kind, status, "
        "started_at) VALUES (%s, %s, 'read', 'running', now()) RETURNING id",
        (V2, V1),
    ).fetchone()
    assert row is not None
    conn.execute("UPDATE connector_shadow_runs SET polls = 1, same_count = 418")
    with refused(errors.CheckViolation, match="never go down"):
        attempt(conn, "UPDATE connector_shadow_runs SET same_count = 417")
    with refused(errors.CheckViolation, match="plan_counts_for_plan"):
        attempt(conn, "UPDATE connector_shadow_runs SET plan_runs = 1")
    conn.execute("UPDATE connector_shadow_runs SET status = 'completed', ended_at = now()")
    with refused(errors.InsufficientPrivilege, match="never changes"):
        attempt(conn, "UPDATE connector_shadow_runs SET missing_count = 1")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "DELETE FROM connector_shadow_runs")


def test_a_process_load_only_moves_last_seen(conn: Conn) -> None:
    _baseline(conn)
    conn.execute(
        "INSERT INTO connector_loads (process_instance, process_kind, connector_id, version_id, "
        "status, loaded_at, last_seen_at) VALUES ('worker:knots-worker-1:3', 'worker', "
        "'defender-xdr', %s, 'loaded', now(), now())",
        (V1,),
    )
    as_role(conn, "app_rw")
    conn.execute("UPDATE connector_loads SET last_seen_at = now() + interval '5 seconds'")
    with refused(errors.InsufficientPrivilege):
        attempt(conn, "UPDATE connector_loads SET status = 'refused', refusal = 'hash_mismatch'")


def test_owner_approvals_of_a_connector_version(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name) VALUES ('admin1', 'A'), ('sbrunner', 'S. Brunner')"
    )
    conn.execute(
        "INSERT INTO approvals (subject_type, subject_id, requested_by, approver_id, decision, "
        "decided_at) VALUES ('connector_version', %s, 'admin1', 'sbrunner', 'approve', now())",
        (V2,),
    )


def test_action_runs_record_the_connector_version(conn: Conn) -> None:
    conn.execute("INSERT INTO users (id, display_name) VALUES ('rkeller', 'R. Keller')")
    conn.execute("INSERT INTO assignment_groups VALUES ('cn-soc', 'SOC', 'detection')")
    conn.execute(
        "INSERT INTO tickets (id, type, title, state, priority, classification, "
        "assignment_group_id) VALUES "
        "('SEC-INC-0992', 'incident', 'a', 'new', 'low', 'internal', 'cn-soc')"
    )
    conn.execute(
        "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, idempotency_key, "
        "planned_connector_version, connector_version, implementation, content_sha256) VALUES "
        "('endpoint.isolate', 'SEC-INC-0992', 'succeeded', 'rkeller', 'cn-k1', 1, 2, 'script', "
        "%s)",
        (HASH,),
    )
    conn.execute(
        "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, idempotency_key) "
        "VALUES ('pam.checkout_account', 'SEC-INC-0992', 'pending', 'rkeller', 'cn-k2')"
    )
    for version, implementation, content, match in (
        (2, None, HASH, "executed_version_recorded"),
        (2, "script", None, "executed_version_recorded"),
        (0, "script", HASH, "connector_versions_positive"),
        (2, "native", HASH, "connector_implementation"),
    ):
        with refused(errors.CheckViolation, match=match):
            attempt(
                conn,
                "INSERT INTO action_runs (action_id, ticket_id, status, requested_by, "
                "idempotency_key, connector_version, implementation, content_sha256) VALUES "
                "('endpoint.isolate', 'SEC-INC-0992', 'queued', 'rkeller', 'cn-k3', %s, %s, %s)",
                (version, implementation, content),
            )


def test_action_runs_keep_their_row_level_security(conn: Conn) -> None:
    row = conn.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'action_runs'"
    ).fetchone()
    assert row == (True, True)
    tables = conn.execute(
        "SELECT relname FROM pg_class WHERE relname = ANY(%s) AND relrowsecurity",
        (list(CONNECTOR_TABLES),),
    ).fetchall()
    assert tables == []


def _counts(dsn: str) -> tuple[object, object]:
    with psycopg.connect(dsn) as conn:
        tables = conn.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY(%s)",
            (list(CONNECTOR_TABLES),),
        ).fetchone()
        columns = conn.execute(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' "
            "AND table_name = 'action_runs' AND column_name = ANY(%s)",
            (list(ACTION_RUN_COLUMNS),),
        ).fetchone()
    assert tables is not None
    assert columns is not None
    return tables[0], columns[0]


def test_0020_downgrades_and_upgrades_again(database_url: str) -> None:
    dsn = database_url.replace("postgresql+psycopg://", "postgresql://")
    downgrade("0019", database_url)
    try:
        assert current_revision(database_url) == "0019"
        assert _counts(dsn) == (0, 0)
        upgrade(database_url, "0020")
        assert current_revision(database_url) == "0020"
        assert _counts(dsn) == (len(CONNECTOR_TABLES), len(ACTION_RUN_COLUMNS))
    finally:
        upgrade(database_url)
