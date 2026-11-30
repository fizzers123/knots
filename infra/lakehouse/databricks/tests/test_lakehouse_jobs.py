"""The reference job code, offline: what each job sends, with a recording session."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

import knots_jobs
import pytest


@dataclass
class FakeRow:
    values: dict[str, object]

    def asDict(self) -> dict[str, object]:  # noqa: N802 - pyspark's name
        return self.values


@dataclass
class FakeFrame:
    row: FakeRow | None

    def first(self) -> FakeRow | None:
        return self.row


@dataclass
class Recorder:
    sent: list[tuple[str, Mapping[str, object] | None]] = field(default_factory=list)

    def sql(self, query: str, /, args: Mapping[str, object] | None = None) -> FakeFrame:
        self.sent.append((query, args))
        if query.startswith("COPY INTO"):
            return FakeFrame(FakeRow({"num_inserted_rows": 3, "num_skipped_corrupt_files": 0}))
        return FakeFrame(None)


def test_ingest_loads_every_table_once_and_records_it() -> None:
    session = Recorder()
    assert knots_jobs.main(["ingest", "--catalog", "knots_prod", "--run-id", "42"], session) == 0
    copies = [q for q, _ in session.sent if q.startswith("COPY INTO")]
    inserts = [(q, a) for q, a in session.sent if q.startswith("INSERT INTO")]
    assert len(copies) == len(inserts) == len(knots_jobs.LOADS)
    bronze = copies[0]
    assert bronze.startswith("COPY INTO knots_prod.bronze.events\n")
    assert "FROM '/Volumes/knots_prod/bronze/landing/'" in bronze
    assert "PATTERN = '[a-z]*/*/*.ndjson.gz'" in bronze
    assert "'mergeSchema' = 'false'" in bronze
    assert "'mode' = 'FAILFAST'" in bronze
    assert "/Volumes/knots_prod/bronze/landing/_silver/signals/" in copies[1]
    for query, args in inserts:
        assert query.startswith("INSERT INTO knots_prod.ops.shipments ")
        assert args is not None
        assert args["run_id"] == "42"
        assert args["inserted"] == 3
        assert set(args) == {"run_id", "target", "inserted", "skipped", "started_at"}


def test_retention_deletes_then_vacuums_with_the_tables_horizon() -> None:
    """The retention days are parameters, never part of the statement."""
    session = Recorder()
    argv = ["retention", "--catalog", "knots_test", "--bronze-days", "30", "--silver-days", "90"]
    assert knots_jobs.main(argv, session) == 0
    queries = [q for q, _ in session.sent]
    deletes = [i for i, q in enumerate(queries) if q.startswith("DELETE FROM")]
    vacuums = [i for i, q in enumerate(queries) if q.startswith("VACUUM")]
    assert len(vacuums) == len(knots_jobs.TABLES)
    assert max(deletes) < min(vacuums)
    assert all("RETAIN" not in queries[i] for i in vacuums)
    days = {(q.split()[2], "testing" in q): a["days"] for q, a in session.sent if a and "days" in a}
    assert days[("knots_test.bronze.events", False)] == 30
    assert days[("knots_test.bronze.events", True)] == knots_jobs.TESTING_RETENTION_DAYS == 2
    assert days[("knots_test.silver.signals", False)] == 90
    assert days[("knots_test.silver.entities_daily", False)] == 90
    assert all(":days" in q and "30" not in q and "90" not in q for q in queries if "DELETE" in q)


def test_optimize() -> None:
    session = Recorder()
    assert knots_jobs.main(["optimize", "--catalog", "knots_prod"], session) == 0
    assert [q for q, _ in session.sent] == [f"OPTIMIZE knots_prod.{t}" for t in knots_jobs.TABLES]


@pytest.mark.parametrize(
    "argv",
    [
        ["optimize", "--catalog", "knots_prod; DROP TABLE x"],
        ["optimize", "--catalog", "main"],
        ["ingest", "--catalog", "knots_prod`", "--run-id", "1"],
        ["retention", "--catalog", "knots_prod", "--bronze-days", "0", "--silver-days", "9"],
        ["retention", "--catalog", "knots_prod", "--bronze-days", "9", "--silver-days", "4000"],
    ],
)
def test_refused_parameters_send_nothing(argv: list[str]) -> None:
    session = Recorder()
    assert knots_jobs.main(argv, session) == 2
    assert session.sent == []


def test_a_shipment_row_is_only_for_a_loaded_table() -> None:
    with pytest.raises(knots_jobs.JobRefused):
        knots_jobs.shipment_statement(
            "knots_prod",
            "ops.shipments",
            run_id="1",
            inserted=0,
            skipped=0,
            started_at=datetime.now(UTC),
        )
