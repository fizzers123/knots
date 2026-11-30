"""Reference job code of the KNOTS lakehouse (ADR 0019 section 6.1, LY-033).

One self-contained file, run by the three Lakeflow Jobs of ``jobs.tf`` from a pinned
commit (``spark_python_task`` with ``source = "GIT"``); the first parameter picks the job:

- ``ingest --catalog <c> --run-id <id>``: ``COPY INTO`` the Bronze and Silver tables from
  the landing volume (idempotent by file), then one row per table in ``ops.shipments``;
- ``retention --catalog <c> --bronze-days <n> --silver-days <n>``: ``DELETE`` older than
  the retention (canary rows after 2 days), then ``VACUUM`` with the table's own horizon
  (``delta.deletedFileRetentionDuration``, 7 days);
- ``optimize --catalog <c>``: ``OPTIMIZE`` (liquid clustering).

The statements are built by pure functions and tested offline
(``tests/test_lakehouse_jobs.py``). Values go in as named parameter markers; the only
interpolated names are the catalog and the tables, checked against a closed pattern and
list first. The job logs counts and table names only, never a row (LG13).
"""

import argparse
import importlib
import logging
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final, Protocol, cast

log = logging.getLogger("knots.lakehouse")

CATALOG_PATTERN: Final = re.compile(r"^knots_[a-z][a-z0-9_]{0,30}$")
TESTING_RETENTION_DAYS: Final = 2
"""Canary rows (``testing``) are kept 2 days, as in KNOTS (LG7)."""
MAX_RETENTION_DAYS: Final = 3650

BRONZE_TABLE: Final = "bronze.events"
SILVER_TABLES: Final = ("silver.signals", "silver.entities_daily")
OPS_TABLE: Final = "ops.shipments"
TABLES: Final = (BRONZE_TABLE, *SILVER_TABLES, OPS_TABLE)

LOADS: Final[Mapping[str, tuple[str, str, Sequence[tuple[str, str]]]]] = {
    BRONZE_TABLE: (
        "",
        "[a-z]*/*/*.ndjson.gz",
        (
            ("id", "STRING"),
            ("source_id", "STRING"),
            ("connector_version", "INT"),
            ("request_name", "STRING"),
            ("event_kind", "STRING"),
            ("occurred_at", "TIMESTAMP"),
            ("received_at", "TIMESTAMP"),
            ("received_date", "DATE"),
            ("entity_ids", "ARRAY<STRING>"),
            ("payload", "STRING"),
            ("payload_sha256", "STRING"),
            ("classification", "STRING"),
            ("testing", "BOOLEAN"),
            ("outcome", "STRING"),
            ("reason", "STRING"),
            ("flow_id", "STRING"),
            ("flow_version", "INT"),
            ("seal_hour", "TIMESTAMP"),
        ),
    ),
    "silver.signals": (
        "_silver/signals/",
        "*/*.ndjson.gz",
        (
            ("id", "STRING"),
            ("source_id", "STRING"),
            ("external_id", "STRING"),
            ("kind", "STRING"),
            ("severity", "STRING"),
            ("title", "STRING"),
            ("observed_at", "TIMESTAMP"),
            ("received_at", "TIMESTAMP"),
            ("received_date", "DATE"),
            ("entity_refs", "ARRAY<STRING>"),
            ("disposition", "STRING"),
            ("classification", "STRING"),
            ("testing", "BOOLEAN"),
        ),
    ),
    "silver.entities_daily": (
        "_silver/entities_daily/",
        "*/*.ndjson.gz",
        (
            ("snapshot_date", "DATE"),
            ("entity_id", "STRING"),
            ("kind", "STRING"),
            ("attributes", "STRING"),
            ("sources", "ARRAY<STRING>"),
        ),
    ),
}
"""The column casts of each load: the landing files are NDJSON with the export schema's
names (vibesoar_layers.export for Bronze); every column is cast to the table's type."""

RETENTION: Final[Mapping[str, tuple[str, bool]]] = {
    BRONZE_TABLE: ("received_date", True),
    "silver.signals": ("received_date", True),
    "silver.entities_daily": ("snapshot_date", False),
    OPS_TABLE: ("CAST(finished_at AS DATE)", False),
}
"""Which date column retention reads, and whether the table has canary rows."""


class JobRefused(Exception):  # noqa: N818 - named like the refusal it carries
    """A parameter outside its bounds; ``code`` names it, never the value."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"refused: {code}")


@dataclass(frozen=True, slots=True)
class Statement:
    """One SQL statement and its named parameters (``:name`` markers)."""

    sql: str
    args: Mapping[str, object] = field(default_factory=dict)
    table: str = ""
    """The table it acts on, for the count in the log and in ``ops.shipments``."""


class Row(Protocol):
    def asDict(self) -> dict[str, object]: ...  # noqa: N802 - pyspark's name


class DataFrame(Protocol):
    def first(self) -> Row | None: ...


class SqlSession(Protocol):
    """The part of ``pyspark.sql.SparkSession`` the jobs use."""

    def sql(self, query: str, /, args: Mapping[str, object] | None = None) -> DataFrame: ...


def checked_catalog(catalog: str) -> str:
    if not CATALOG_PATTERN.fullmatch(catalog):
        raise JobRefused("catalog")
    return catalog


def checked_days(days: int, code: str) -> int:
    if not 1 <= days <= MAX_RETENTION_DAYS:
        raise JobRefused(code)
    return days


def landing(catalog: str) -> str:
    return f"/Volumes/{checked_catalog(catalog)}/bronze/landing/"


def ingest_statements(catalog: str) -> list[Statement]:
    """``COPY INTO`` per table, idempotent by file (a file loads once, whatever reruns)."""
    root = landing(catalog)
    statements = []
    for table, (folder, pattern, columns) in LOADS.items():
        select = ",\n    ".join(f"CAST({name} AS {kind}) AS {name}" for name, kind in columns)
        sql = (
            f"COPY INTO {catalog}.{table}\n"
            f"FROM (\n  SELECT\n    {select}\n  FROM '{root}{folder}'\n)\n"
            "FILEFORMAT = JSON\n"
            f"PATTERN = '{pattern}'\n"
            "FORMAT_OPTIONS ('mode' = 'FAILFAST', 'inferTimestamp' = 'false')\n"
            "COPY_OPTIONS ('mergeSchema' = 'false')"
        )
        statements.append(Statement(sql=sql, table=table))
    return statements


def shipment_statement(
    catalog: str,
    table: str,
    *,
    run_id: str,
    inserted: int,
    skipped: int,
    started_at: datetime,
) -> Statement:
    """One row of ``ops.shipments`` for one load: counts and times only."""
    if table not in LOADS:
        raise JobRefused("table")
    return Statement(
        sql=(
            f"INSERT INTO {checked_catalog(catalog)}.{OPS_TABLE} "  # noqa: S608 - checked names, values as markers
            "(run_id, target, inserted_rows, skipped_corrupt_files, started_at, finished_at) "
            "VALUES (:run_id, :target, :inserted, :skipped, :started_at, current_timestamp())"
        ),
        args={
            "run_id": run_id,
            "target": table,
            "inserted": inserted,
            "skipped": skipped,
            "started_at": started_at,
        },
        table=OPS_TABLE,
    )


def retention_statements(catalog: str, *, bronze_days: int, silver_days: int) -> list[Statement]:
    """``DELETE`` past the retention, canary rows past 2 days, then ``VACUUM``.

    ``VACUUM`` keeps the table's own horizon (7 days); it never takes ``RETAIN``, so a
    shorter horizon can never be forced from here. Time travel ends with it.
    """
    checked_catalog(catalog)
    days = {
        BRONZE_TABLE: checked_days(bronze_days, "bronze_days"),
        "silver.signals": checked_days(silver_days, "silver_days"),
        "silver.entities_daily": silver_days,
        OPS_TABLE: checked_days(max(bronze_days, silver_days), "ops_days"),
    }
    statements = []
    for table, (column, has_testing) in RETENTION.items():
        statements.append(
            Statement(
                sql=(
                    f"DELETE FROM {catalog}.{table} "  # noqa: S608 - checked names, values as markers
                    f"WHERE {column} < date_sub(current_date(), :days)"
                ),
                args={"days": days[table]},
                table=table,
            )
        )
        if has_testing:
            statements.append(
                Statement(
                    sql=(
                        f"DELETE FROM {catalog}.{table} "  # noqa: S608 - checked names, values as markers
                        f"WHERE testing AND {column} < date_sub(current_date(), :days)"
                    ),
                    args={"days": TESTING_RETENTION_DAYS},
                    table=table,
                )
            )
    statements.extend(Statement(sql=f"VACUUM {catalog}.{table}", table=table) for table in TABLES)
    return statements


def optimize_statements(catalog: str) -> list[Statement]:
    checked_catalog(catalog)
    return [Statement(sql=f"OPTIMIZE {catalog}.{table}", table=table) for table in TABLES]


def _count(row: Row | None, key: str) -> int:
    value = row.asDict().get(key) if row is not None else None
    return value if isinstance(value, int) else 0


def run(session: SqlSession, statements: Sequence[Statement]) -> list[Row | None]:
    results = []
    for statement in statements:
        results.append(session.sql(statement.sql, args=dict(statement.args) or None).first())
        log.info("statement done table=%s", statement.table)
    return results


def ingest(session: SqlSession, catalog: str, run_id: str) -> int:
    """Load every table, record each load; returns the rows inserted."""
    total = 0
    for statement in ingest_statements(catalog):
        started = datetime.now(UTC)
        (row,) = run(session, [statement])
        inserted = _count(row, "num_inserted_rows")
        skipped = _count(row, "num_skipped_corrupt_files")
        run(
            session,
            [
                shipment_statement(
                    catalog,
                    statement.table,
                    run_id=run_id,
                    inserted=inserted,
                    skipped=skipped,
                    started_at=started,
                )
            ],
        )
        log.info("loaded table=%s rows=%d", statement.table, inserted)
        total += inserted
    return total


def _session() -> SqlSession:
    module = importlib.import_module("pyspark.sql")
    return cast(SqlSession, module.SparkSession.builder.getOrCreate())


def main(argv: Sequence[str] | None = None, session: SqlSession | None = None) -> int:
    parser = argparse.ArgumentParser(prog="knots_jobs")
    sub = parser.add_subparsers(dest="job", required=True)
    for name in ("ingest", "retention", "optimize"):
        job = sub.add_parser(name)
        job.add_argument("--catalog", required=True)
        if name == "ingest":
            job.add_argument("--run-id", required=True)
        if name == "retention":
            job.add_argument("--bronze-days", type=int, required=True)
            job.add_argument("--silver-days", type=int, required=True)
    args = parser.parse_args(argv)
    catalog = str(args.catalog)
    try:
        if args.job == "ingest":
            ingest(session or _session(), checked_catalog(catalog), str(args.run_id))
        elif args.job == "retention":
            statements = retention_statements(
                catalog, bronze_days=int(args.bronze_days), silver_days=int(args.silver_days)
            )
            run(session or _session(), statements)
        else:
            run(session or _session(), optimize_statements(catalog))
    except JobRefused as refused:
        log.error("refused code=%s", refused.code)
        return 2
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    sys.exit(main())
