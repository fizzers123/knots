"""The tables are one definition in three places: ``tables.json`` (Terraform),
``sql/tables.sql`` (an operator's DDL) and the loads of the ingest job; ``bronze.events`` is
exactly the export schema of ``vibesoar_layers.export`` (ADR 0019 section 6.2, LG8)."""

import json
import re
from pathlib import Path

import knots_jobs
from pydantic import BaseModel, ConfigDict

from vibesoar_layers.export import EXPORT_FIELDS

ROOT = Path(__file__).resolve().parents[1]


class Column(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    type: str
    nullable: bool


class Table(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    schema_: str
    name: str
    comment: str
    clusterBy: list[str]  # noqa: N815 - the file's key
    columns: list[Column]


class TablesFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    comment: str
    properties: dict[str, str]
    tables: list[Table]


def reference() -> TablesFile:
    data = json.loads((ROOT / "tables.json").read_text(encoding="utf-8"))
    for table in data["tables"]:
        table["schema_"] = table.pop("schema")
    return TablesFile.model_validate(data)


def by_name() -> dict[str, Table]:
    return {f"{t.schema_}.{t.name}": t for t in reference().tables}


def test_bronze_events_is_exactly_the_export_schema() -> None:
    columns = [c.name for c in by_name()["bronze.events"].columns]
    assert tuple(columns) == EXPORT_FIELDS


def test_the_tables_of_adr_0019() -> None:
    """Gold stays in KNOTS: no work item, no person beyond entity ids."""
    tables = by_name()
    assert set(tables) == {
        "bronze.events",
        "silver.signals",
        "silver.entities_daily",
        "ops.shipments",
    }
    assert set(tables) == set(knots_jobs.TABLES)
    assert tables["bronze.events"].clusterBy == ["source_id", "received_date"]
    for table in tables.values():
        names = [c.name for c in table.columns]
        assert len(names) == len(set(names))
        assert set(table.clusterBy) <= set(names)
    signals = {c.name for c in tables["silver.signals"].columns}
    assert "ticket_id" not in signals
    assert "disposition" in signals


def test_delta_properties() -> None:
    """Deletion vectors off: DELETE rewrites files, so VACUUM really removes purged rows. Not
    append-only: retention needs DELETE (MODIFY only for ingest and retention)."""
    properties = reference().properties
    assert properties["delta.deletedFileRetentionDuration"] == "interval 7 days"
    assert properties["delta.enableDeletionVectors"] == "false"
    assert "delta.appendOnly" not in properties
    tables_tf = (ROOT / "tables.tf").read_text(encoding="utf-8")
    assert '"delta.enableChangeDataFeed" = tostring(var.change_data_feed)' in tables_tf
    assert '"delta.appendOnly"' not in tables_tf


SQL_TABLE = re.compile(
    r"CREATE TABLE IF NOT EXISTS (\w+)\.(\w+) \((.*?)\n\)\nUSING DELTA\nCLUSTER BY \(([^)]*)\)"
    r"\nCOMMENT '([^']*)'\nTBLPROPERTIES \((.*?)\n\);",
    re.DOTALL,
)


def test_the_sql_ddl_equals_tables_json() -> None:
    text = (ROOT / "sql" / "tables.sql").read_text(encoding="utf-8")
    assert "USE CATALOG IDENTIFIER(:catalog);" in text
    parsed = SQL_TABLE.findall(text)
    tables = by_name()
    assert len(parsed) == len(tables) == text.count("CREATE TABLE")
    properties = dict(reference().properties) | {"delta.enableChangeDataFeed": "false"}
    for schema, name, body, cluster, comment, props in parsed:
        table = tables[f"{schema}.{name}"]
        columns = []
        for line in body.strip().splitlines():
            match = re.fullmatch(r"\s*(\w+) (\S+?)( NOT NULL)?,?", line)
            assert match, line
            columns.append(Column(name=match[1], type=match[2], nullable=not match[3]))
        assert columns == table.columns
        assert [c.strip() for c in cluster.split(",")] == table.clusterBy
        assert comment == table.comment
        assert dict(re.findall(r"'([^']+)' = '([^']*)'", props)) == properties


def test_the_ingest_job_loads_every_column_with_its_type() -> None:
    tables = by_name()
    for table, (_folder, _pattern, columns) in knots_jobs.LOADS.items():
        assert [(c.name, c.type) for c in tables[table].columns] == list(columns)
    assert set(knots_jobs.LOADS) == set(tables) - {"ops.shipments"}
    assert set(knots_jobs.RETENTION) == set(tables)
