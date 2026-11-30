"""Database helpers for the demo seed tests: snapshots and a text dump of every table."""

from sqlalchemy import Engine, select, text

from vibesoar_db.models import Base

type Snapshot = dict[str, list[tuple[object, ...]]]


def snapshot(engine: Engine) -> Snapshot:
    """Every row of every application table, ordered by primary key."""
    result: Snapshot = {}
    with engine.connect() as connection:
        for table in Base.metadata.sorted_tables:
            stmt = select(table).order_by(*table.primary_key.columns)
            result[table.name] = [tuple(row) for row in connection.execute(stmt)]
    return result


def dump_text(engine: Engine) -> str:
    """All application tables as JSON text, one row per line (what a scan must check)."""
    lines: list[str] = []
    with engine.connect() as connection:
        for table in Base.metadata.sorted_tables:
            rows = connection.execute(
                text(f"SELECT row_to_json(t)::text FROM {table.name} t")  # noqa: S608 ORM table names, never input
            )
            lines.extend(str(row[0]) for row in rows)
    return "\n".join(lines)
