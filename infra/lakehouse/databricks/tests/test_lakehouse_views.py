"""Canary rows never reach the bank's hunting (LY-T15, LY-040): ``testing`` is shipped as a
column of both tables, and every hunting view of the reference filters it with a top-level
``WHERE NOT testing`` that no other predicate can widen."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEWS = ROOT / "sql" / "hunting_views.sql"

_VIEW = re.compile(
    r"CREATE\s+OR\s+REPLACE\s+VIEW\s+(?P<name>[\w.]+)(?P<body>.*?);[ \t]*$",
    re.IGNORECASE | re.DOTALL | re.MULTILINE,
)
"""A view up to the ``;`` that ends its line (a ``COMMENT`` string may hold one)."""
_FROM = re.compile(r"\bFROM\s+(?P<table>[\w.]+)", re.IGNORECASE)
_WHERE = re.compile(
    r"\bWHERE\s+NOT\s+testing\s*(?:AND\s*\((?P<rest>[^;]*)\)\s*)?$", re.IGNORECASE | re.DOTALL
)


def _without_comments(sql: str) -> str:
    return "\n".join(line.split("--", 1)[0] for line in sql.splitlines())


def views() -> dict[str, str]:
    sql = _without_comments(VIEWS.read_text(encoding="utf-8"))
    return {m["name"]: m["body"] for m in _VIEW.finditer(sql)}


def tables_with_testing() -> set[str]:
    data = json.loads((ROOT / "tables.json").read_text(encoding="utf-8"))
    return {
        f"{t['schema']}.{t['name']}"
        for t in data["tables"]
        if any(c["name"] == "testing" and c["type"] == "BOOLEAN" for c in t["columns"])
    }


def test_testing_is_shipped_with_bronze_and_silver() -> None:
    assert {"bronze.events", "silver.signals"} <= tables_with_testing()


def test_every_hunting_view_filters_testing_rows() -> None:
    found = views()
    assert set(found) == {"bronze.v_events_meta", "silver.v_signals"}
    for name, body in found.items():
        [table] = [m["table"] for m in _FROM.finditer(body)]
        assert table in tables_with_testing(), name
        where = body[body.upper().rindex("WHERE") :]
        matched = _WHERE.search(where)
        assert matched is not None, f"{name}: not filtered by a top-level NOT testing"
        rest = matched["rest"] or ""
        assert "testing" not in rest.lower(), f"{name}: testing named again"
        assert body.upper().count("WHERE") == 1, f"{name}: one WHERE clause"
