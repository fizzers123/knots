"""Migration 0030 (NB-035): every ``silver_records`` row carries the id of the transaction
that last wrote it (``change_seq``), set by the trigger whatever the writer sends; an
upsert that keeps the record leaves it; ``records_guard`` still keeps dataset and key."""

import psycopg
import pytest

from vibesoar_db.migrate import current_revision, downgrade, upgrade

type Conn = psycopg.Connection[tuple[object, ...]]

INSERT = (
    "INSERT INTO silver_records (dataset, record_key, record, record_sha256, classification, "
    "notebook_id, notebook_version, observed_at, change_seq) VALUES ('signals', %s, '{}', "
    "%s, 'internal', 'detection/silver-sentinel', 1, now(), -5)"
)


def system(conn: Conn) -> None:
    conn.execute("SET ROLE app_rw")
    conn.execute("SELECT set_config('vibesoar.system_scope', 'on', true)")


def change(conn: Conn, key: str) -> int:
    row = conn.execute(
        "SELECT change_seq FROM silver_records WHERE record_key = %s", (key,)
    ).fetchone()
    assert row is not None
    return int(str(row[0]))


def test_a_write_takes_a_new_number_whatever_the_writer_sends(conn: Conn) -> None:
    """app_rw may not set the number itself."""
    system(conn)
    conn.execute(INSERT, ('["sentinel","x-1"]', "a" * 64))
    first = change(conn, '["sentinel","x-1"]')
    assert first > 0, "never the writer's value (-5)"
    conn.execute(
        "UPDATE silver_records SET record_sha256 = %s, version = version + 1 WHERE record_key = %s",
        ("b" * 64, '["sentinel","x-1"]'),
    )
    assert change(conn, '["sentinel","x-1"]') > first
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "UPDATE silver_records SET change_seq = 7, version = version + 1 WHERE record_key = %s",
            ('["sentinel","x-1"]',),
        )


def test_an_update_in_a_later_transaction_moves_the_change_forward(conn: Conn) -> None:
    """As the owner (the trigger fires for everyone); the row is removed afterwards."""
    conn.execute(INSERT, ('["sentinel","x-2"]', "a" * 64))
    first = change(conn, '["sentinel","x-2"]')
    conn.commit()
    conn.execute(
        "UPDATE silver_records SET record_sha256 = %s, version = version + 1 WHERE record_key = %s",
        ("c" * 64, '["sentinel","x-2"]'),
    )
    assert change(conn, '["sentinel","x-2"]') > first
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "UPDATE silver_records SET record_key = %s, version = version + 1 "
            "WHERE record_key = %s",
            ('["sentinel","x-3"]', '["sentinel","x-2"]'),
        )
    conn.rollback()
    conn.execute("DELETE FROM silver_records WHERE record_key = %s", ('["sentinel","x-2"]',))
    conn.commit()


def test_0030_goes_down_to_0029_and_up_again(database_url: str, head: str) -> None:
    downgrade("0029", database_url)
    assert current_revision(database_url) == "0029"
    upgrade(database_url)
    assert current_revision(database_url) == head


def test_a_second_silver_writer_waits_until_the_first_ends(database_url: str, conn: Conn) -> None:
    """The first writer's insert holds the lock while it is not committed."""
    from sqlalchemy.engine import make_url

    system(conn)
    conn.execute(INSERT, ('["sentinel","x-4"]', "a" * 64))
    url = make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    with psycopg.connect(url) as other:
        other.execute("SET lock_timeout = '200ms'")
        system(other)
        with pytest.raises(psycopg.errors.LockNotAvailable):
            other.execute(INSERT, ('["sentinel","x-5"]', "a" * 64))
        other.rollback()
