"""The pure rule of ``scheduled_reads`` (``vibesoar_db.scheduled_reads``, NB-041; moved with
its function for NB-042). The rules over the database are tested where the rows are
written (``apps/worker/tests/capability_data/test_scheduled_reads.py``)."""

from datetime import UTC, datetime, timedelta

from vibesoar_db import models as db
from vibesoar_db.scheduled_reads import read_degraded


def test_the_rule_without_a_database() -> None:
    now = datetime.now(UTC)
    row = db.ScheduledRead(
        source_id="entra-id",
        every_seconds=300,
        started_at=now,
        status="succeeded",
        succeeded_at=now,
    )
    assert not read_degraded(row, False, now + timedelta(seconds=900))
    assert read_degraded(row, False, now + timedelta(seconds=901))
    assert read_degraded(row, True, now)
    assert read_degraded(None, False, now)
