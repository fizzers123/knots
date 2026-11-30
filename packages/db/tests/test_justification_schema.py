"""Migration 0022 (BD-001): the change work item becomes a mandatory justification.

Up and down run on a scratch database of their own (the session database stays at head
for the other tests): rows written at 0021 with a change work item come out of 0022 as the
text ``"Change work item <id>"`` and go back to the id on the way down. A justification
0022 did not write blocks the downgrade. The grep test proves that nothing outside the
migration history and the API's refusal tests, named by path and test function, still names
the change work item.
"""

import ast
import re
import secrets
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg import errors, sql
from sqlalchemy.engine import make_url

from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]
type TestFunction = ast.FunctionDef | ast.AsyncFunctionDef

ROOT = Path(__file__).resolve().parents[3]
HASH = "a" * 64
COMMIT = "9fceb02d0ae598e95dc970b74767f19372d61af8"
CONFIG_V2 = "00000000-0000-4000-8000-000000002202"
CONNECTOR_V2 = "00000000-0000-4000-8000-000000002212"
TABLES = ("config_versions", "connector_versions", "reprocess_runs", "layer_backends")
FREE_TEXT = "Insider Risk needs HR need-to-know for its cases (C14)."


def _dsn(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture
def scratch(database_url: str) -> Iterator[str]:
    """A database of this test alone, on the server of the session database."""
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    with psycopg.connect(_dsn(database_url), autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(database_url).set(database=name).render_as_string(hide_password=False)
    try:
        yield url
    finally:
        with psycopg.connect(_dsn(database_url), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _at_0021(conn: Conn) -> None:
    """One row with a change work item per table, as CF-020, CN-020 and LY-001 wrote them,
    and a validated version without one."""
    conn.execute(
        "INSERT INTO config_versions (domain, version, origin, content_sha256, compiled, "
        "compiled_sha256, schema_version, status, author_id, committed_at, synced_at) VALUES "
        "('rbac', 1, 'baseline', %s, '{}'::jsonb, %s, 1, 'in_prod', 'vibesoar', now(), now())",
        (HASH, HASH),
    )
    for version, version_id, deployed in ((2, CONFIG_V2, True), (3, None, False)):
        row = conn.execute(
            "INSERT INTO config_versions (id, domain, version, commit_sha, content_sha256, "
            "status, author_id, contributor_ids, committed_at, synced_at) VALUES "
            "(coalesce(%s::uuid, gen_random_uuid()), 'rbac', %s, %s, %s, 'draft', 'admin1', "
            "'{admin1}', now(), now()) RETURNING id",
            (version_id, version, COMMIT if deployed else "b" * 40, HASH),
        ).fetchone()
        assert row is not None
        conn.execute(
            "UPDATE config_versions SET status = 'validated', compiled = '{}'::jsonb, "
            "compiled_sha256 = %s, schema_version = 1 WHERE id = %s",
            (HASH, row[0]),
        )
    conn.execute(
        "UPDATE config_versions SET status = 'in_test', deployed_by = 'admin1', "
        "deployed_at = now(), change_ticket_id = 'SVC-REQ-50001' WHERE id = %s",
        (CONFIG_V2,),
    )
    conn.execute(
        "INSERT INTO connector_versions (id, connector_id, version, commit_sha, content_sha256, "
        "status, author_id, contributor_ids, committed_at, synced_at) VALUES "
        "(%s, 'defender-xdr', 2, %s, %s, 'draft', 'admin1', '{admin1}', now(), now())",
        (CONNECTOR_V2, COMMIT, HASH),
    )
    conn.execute(
        "UPDATE connector_versions SET status = 'validated', compiled = '{}'::jsonb, "
        "compiled_sha256 = %s, script_hashes = '[]'::jsonb, schema_version = 1, "
        "reads_changed = true, actions_changed = false, owner_approval_required = false "
        "WHERE id = %s",
        (HASH, CONNECTOR_V2),
    )
    conn.execute(
        "UPDATE connector_versions SET status = 'in_test', deployed_by = 'admin1', "
        "deployed_at = now(), change_ticket_id = 'SVC-REQ-60001' WHERE id = %s",
        (CONNECTOR_V2,),
    )
    _flow(conn)
    _reprocess(conn, "change_ticket_id", "SVC-REQ-48290")
    conn.execute(
        "INSERT INTO layer_backends (backend_id, kind, actor_id, change_ticket_id, reason) "
        "VALUES ('databricks', 'deactivate', 'admin1', 'SVC-REQ-48291', 'Reconciliation.')"
    )


def _flow(conn: Conn) -> None:
    conn.execute(
        "INSERT INTO users (id, display_name, roles) VALUES "
        "('admin1', 'Platform Admin', '{platform_admin}') ON CONFLICT DO NOTHING"
    )
    conn.execute(
        "INSERT INTO flows (id, name, stage, repository_path) "
        "VALUES ('xdr-bd', 'XDR', 'normalise', 'flows/xdr-bd/')"
    )
    conn.execute(
        "INSERT INTO flow_versions (flow_id, version, commit_sha, branch, notebook_sha256, "
        "test_sha256, author_id, committed_at, status) VALUES "
        "('xdr-bd', 1, %s, 'main', %s, %s, 'admin1', now(), 'draft')",
        (COMMIT, HASH, HASH),
    )


def _reprocess(conn: Conn, column: str, value: str) -> None:
    conn.execute(
        sql.SQL(
            "INSERT INTO reprocess_runs (flow_id, flow_version, window_from, window_to, "
            "reason_code, {}, requested_by, status) VALUES ('xdr-bd', 1, "
            "now() - interval '3 days', now() - interval '1 day', 'vendor_schema_change', %s, "
            "'admin1', 'requested')"
        ).format(sql.Identifier(column)),
        (value,),
    )


def _values(conn: Conn, column: str) -> dict[str, list[object]]:
    return {
        table: [
            r[0]
            for r in conn.execute(
                sql.SQL("SELECT {} FROM {} ORDER BY 1 NULLS LAST").format(
                    sql.Identifier(column), sql.Identifier(table)
                )
            ).fetchall()
        ]
        for table in TABLES
    }


def _column_types(conn: Conn, column: str) -> set[object]:
    return {
        r[0]
        for r in conn.execute(
            "SELECT data_type FROM information_schema.columns WHERE table_schema = 'public' "
            "AND column_name = %s AND table_name = ANY(%s)",
            (column, list(TABLES)),
        ).fetchall()
    }


def _checks(conn: Conn) -> set[str]:
    return {
        str(r[0])
        for r in conn.execute(
            "SELECT conname FROM pg_constraint WHERE contype = 'c' AND conrelid = ANY("
            "SELECT oid FROM pg_class WHERE relname = ANY(%s))",
            (list(TABLES),),
        ).fetchall()
    }


def test_0022_migrates_the_change_work_item_to_text_and_back(scratch: str) -> None:
    upgrade(scratch, "0021")
    with psycopg.connect(_dsn(scratch)) as conn:
        _at_0021(conn)

    upgrade(scratch, "0022")
    assert current_revision(scratch) == "0022"
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _values(conn, "justification") == {
            "config_versions": ["Change work item SVC-REQ-50001", None, None],
            "connector_versions": ["Change work item SVC-REQ-60001"],
            "reprocess_runs": ["Change work item SVC-REQ-48290"],
            "layer_backends": ["Change work item SVC-REQ-48291"],
        }
        assert _column_types(conn, "justification") == {"text"}
        assert _column_types(conn, "change_ticket_id") == set()
        checks = _checks(conn)
        assert {f"ck_{t}_justification_is_plain_text" for t in TABLES} <= checks
        assert {
            "ck_config_versions_deployed_with_justification",
            "ck_connector_versions_deployed_with_justification",
            "ck_layer_backends_activation_has_evidence",
        } <= checks
        assert not {c for c in checks if "change_item" in c}
        granted = conn.execute(
            "SELECT has_column_privilege('app_rw', 'config_versions', 'justification', "
            "'UPDATE'), has_column_privilege('app_rw', 'connector_versions', 'justification', "
            "'UPDATE'), has_column_privilege('app_rw', 'reprocess_runs', 'justification', "
            "'UPDATE')"
        ).fetchone()
        assert granted == (True, True, False)
        with pytest.raises(errors.InsufficientPrivilege), conn.transaction():
            conn.execute("UPDATE layer_backends SET justification = %s", (FREE_TEXT,))
        plain = pytest.raises(errors.CheckViolation, match="justification_is_plain_text")
        with plain, conn.transaction():
            _reprocess(conn, "justification", "Too short.")
        deployed = pytest.raises(errors.CheckViolation, match="deployed_with_justification")
        with deployed, conn.transaction():
            conn.execute(
                "UPDATE config_versions SET justification = NULL WHERE id = %s", (CONFIG_V2,)
            )

    downgrade("0021", scratch)
    assert current_revision(scratch) == "0021"
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _values(conn, "change_ticket_id") == {
            "config_versions": ["SVC-REQ-50001", None, None],
            "connector_versions": ["SVC-REQ-60001"],
            "reprocess_runs": ["SVC-REQ-48290"],
            "layer_backends": ["SVC-REQ-48291"],
        }
        assert _column_types(conn, "change_ticket_id") == {"character varying"}
        checks = _checks(conn)
        assert {f"ck_{t}_change_item_is_service_request" for t in TABLES} <= checks
        assert "ck_config_versions_deployed_with_change_item" in checks
        assert not {c for c in checks if "justification" in c}

    upgrade(scratch, "0022")
    assert current_revision(scratch) == "0022"


def test_a_free_justification_blocks_the_downgrade(scratch: str) -> None:
    upgrade(scratch, "0021")
    with psycopg.connect(_dsn(scratch)) as conn:
        _flow(conn)
    upgrade(scratch, "0022")
    with psycopg.connect(_dsn(scratch)) as conn:
        _reprocess(conn, "justification", FREE_TEXT)
    with pytest.raises(Exception, match="name no change work item"):
        downgrade("0021", scratch)
    assert current_revision(scratch) == "0022"
    with psycopg.connect(_dsn(scratch)) as conn:
        assert _values(conn, "justification")["reprocess_runs"] == [FREE_TEXT]


OLD_NAMES = re.compile(r"changeTicketId|change_ticket_id|change_item")
REFUSAL_TESTS = frozenset(
    {
        ("apps/api/tests/config/test_gate.py", "test_the_change_work_item_is_gone_from_the_deploy"),
        (
            "apps/api/tests/connector_content/test_gate.py",
            "test_deploy_and_promotion_need_a_justification",
        ),
    }
)
"""The tests that prove the API refuses the old name, so they must send it: each is a
module-level test function of that file, named exactly, and only the lines of its own body
may name the change work item. A pair whose test is gone or no longer names it fails the
scan or the check after it, so the allowance never outlives the refusal it stands for."""
SCANNED = ("apps", "packages", "scripts", "config", "connectors", "flows", "infra", "e2e")
SUFFIXES = {".py", ".ts", ".tsx", ".js", ".json", ".yaml", ".yml", ".sql", ".sh", ".toml"}
SKIPPED_DIRS = {"node_modules", ".venv", "dist", "build", "__pycache__", ".pytest_cache"}
HISTORY = {
    "packages/db/src/vibesoar_db/migrations/versions/0019_config.py",
    "packages/db/src/vibesoar_db/migrations/versions/0020_connector_content.py",
    "packages/db/src/vibesoar_db/migrations/versions/0021_layers.py",
    "packages/db/src/vibesoar_db/migrations/versions/0022_change_justification.py",
    "packages/db/tests/test_justification_schema.py",
}
"""The migration history, and this test of it, which writes rows as 0021 had them."""


def _code() -> Iterator[Path]:
    for top in SCANNED:
        for path in (ROOT / top).rglob("*"):
            relative = path.relative_to(ROOT)
            if SKIPPED_DIRS & set(relative.parts) or not path.is_file():
                continue
            if path.suffix in SUFFIXES and relative.as_posix() not in HISTORY:
                yield path


def _refusal_tests(relative: str) -> list[TestFunction]:
    """The module-level test functions REFUSAL_TESTS names in this file: every one of them
    must be there, so a renamed or deleted refusal test fails the scan."""
    named = {test for path, test in REFUSAL_TESTS if path == relative}
    if not named:
        return []
    tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"), filename=relative)
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name in named
    ]
    assert sorted(function.name for function in functions) == sorted(named), relative
    return functions


def _lines_of(function: TestFunction) -> set[int]:
    """From the ``def`` line to the end of the body; decorators are not part of it."""
    return set(range(function.lineno, (function.end_lineno or function.lineno) + 1))


def _naming_lines(path: Path) -> set[int]:
    return {
        number
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if OLD_NAMES.search(line)
    }


def test_nothing_but_the_migration_history_names_the_change_work_item() -> None:
    found = [
        f"{relative}:{number}"
        for path in _code()
        for relative in [path.relative_to(ROOT).as_posix()]
        for number in sorted(
            _naming_lines(path).difference(*map(_lines_of, _refusal_tests(relative)))
        )
    ]
    assert found == []


@pytest.mark.parametrize(("relative", "test"), sorted(REFUSAL_TESTS))
def test_every_refusal_test_still_sends_the_old_name(relative: str, test: str) -> None:
    [function] = [f for f in _refusal_tests(relative) if f.name == test]
    assert _naming_lines(ROOT / relative) & _lines_of(function), f"{relative}::{test}"
