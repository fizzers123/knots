import re
from typing import Final

from lint_repository import ROOT
from rule_probes import lines, python_findings

from vibesoar_lint import sast
from vibesoar_lint.catalog_rules import VL_10

SEMGREP_RULES_FILE: Final = ROOT / "apps/api/src/vibesoar_api/security/scanners/semgrep.yml"
RULE_ID_LINE: Final = re.compile(r"^\s*-\s*id:\s*(\S+)\s*$", re.MULTILINE)
MODULE: Final = "apps/api/src/vibesoar_api/tickets/sample.py"
SQL_BUILT: Final = (
    "from sqlalchemy import text\nimport psycopg\nfrom psycopg import sql\n"
    "def q(session, conn, cursor, n: str, m: int) -> None:\n"
    '    text(f"SELECT {n}")\n'
    '    text("SELECT %s" % n)\n'
    '    text("SELECT {}".format(n))\n'
    '    text("SELECT " + n)\n'
    '    text(n + " LIMIT 1")\n'
    '    conn.exec_driver_sql(f"SELECT {n}")\n'
    '    session.execute(f"SELECT {n}")\n'
    '    cursor.executemany(f"INSERT {n}", [])\n'
    '    psycopg.sql.SQL(f"SELECT {n}")\n'
    '    sql.SQL("SELECT " + n)\n'
)
SQL_BOUND: Final = (
    "from typing import Final\nfrom sqlalchemy import text\nfrom psycopg import sql\n"
    'APP_ROLE: Final = "app_rw"\n_COLUMNS: Final = "id, state"\n'
    "def q(session, n: str) -> None:\n"
    '    session.execute(text("SELECT * FROM tickets WHERE id = :id"), {"id": n})\n'
    '    session.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))\n'
    '    text(f"SELECT {_COLUMNS} FROM t " + "LIMIT :n")\n'
    '    sql.SQL("SELECT {}").format(sql.Identifier(n))\n'
)


def test_the_rule_ids_are_the_semgrep_rules() -> None:
    ids = set(RULE_ID_LINE.findall(SEMGREP_RULES_FILE.read_text(encoding="utf-8")))
    assert ids == set(sast.SEMGREP_RULES)


def test_the_bad_example_finds_the_sql_and_the_tls_switch() -> None:
    python, _ = VL_10.bad
    assert lines(python_findings(sast.sast_findings, MODULE, python.text)) == [2, 7]


def test_the_good_example_binds_and_verifies() -> None:
    python, _ = VL_10.good
    assert python_findings(sast.sast_findings, MODULE, python.text) == []


def test_every_semgrep_sql_pattern_is_found() -> None:
    assert lines(python_findings(sast.sast_findings, MODULE, SQL_BUILT)) == list(range(5, 15))


def test_bound_parameters_and_module_constants_pass() -> None:
    assert python_findings(sast.sast_findings, MODULE, SQL_BOUND) == []


def test_every_tls_pattern_is_found() -> None:
    text = (
        "import ssl\nimport httpx\nfrom httpx import AsyncClient\n"
        "httpx.get('x', verify=False)\nhttpx.AsyncClient(verify=False)\n"
        "httpx.Client(timeout=1, verify=False)\nAsyncClient(verify=False)\n"
        "ssl._create_unverified_context()\nhttpx.Client(verify=True)\n"
    )
    assert lines(python_findings(sast.sast_findings, MODULE, text)) == [4, 5, 6, 7, 8]


def test_tests_and_migrations_are_skipped_as_semgrep_skips_them() -> None:
    text = 'from sqlalchemy import text\ntext(f"SELECT {n}")\n'
    for skipped in (
        "apps/api/tests/tickets/test_sample.py",
        "apps/web/src/activity/test/sample.py",
        "packages/db/src/vibesoar_db/migrations/versions/0001_sample.py",
    ):
        assert python_findings(sast.sast_findings, skipped, text) == [], skipped
    tls = "import httpx\nhttpx.Client(verify=False)\n"
    migration = "packages/db/src/vibesoar_db/migrations/versions/0001_sample.py"
    assert lines(python_findings(sast.sast_findings, migration, tls)) == [2]
