"""FT-030, ADR 0025 S7 part 3: the matching step changes no row while no suppression exists.

The Bronze equivalence scenario (generated traffic of every simulated source, malformed,
duplicate, re-read, held, flowed, canary look-alike and linked items, LY-011) runs on two
fresh databases with the same clock: once with ``VIBESOAR_SUPPRESSIONS_ENABLED=false`` and
no ``detection`` version loaded (the intake of before), once with the matching step on and
version 1 of ``detection`` loaded, with zero suppressions. ``signals`` (with
``suppression_id``), ``signal_intake_counters``, cursors, flow origins, ``tickets`` (with
their priorities), ``ticket_tags`` and the outbox are equal row for row, and no match row
exists. A database test: proven by the merge queue.
"""

from pathlib import Path

import pytest
from sqlalchemy import func, select

from vibesoar_db import models as db
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiler import compile_baseline

from .bronze_support import OFF, fresh_database, open_database, system_scope
from .test_bronze_equivalence import differences, dump, scenario, start_time


async def test_the_matching_step_without_suppressions_changes_no_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    start = start_time()
    dumps: list[dict[str, list[dict[str, object]]]] = []
    for enabled in (False, True):
        monkeypatch.setenv("VIBESOAR_SUPPRESSIONS_ENABLED", "true" if enabled else "false")
        with fresh_database() as url:
            async for database in open_database(url):
                if enabled:
                    with use_detection(compile_baseline()):
                        await scenario(database, OFF, start, tmp_path)
                else:
                    await scenario(database, OFF, start, tmp_path)
                dumps.append(await dump(database))
                async with database.owner() as session, session.begin():
                    await system_scope(session)
                    found = await session.scalar(
                        select(func.count()).select_from(db.SuppressionMatch)
                    )
                    assert found == 0
                    marked = await session.scalar(
                        select(func.count())
                        .select_from(db.Signal)
                        .where(db.Signal.suppression_id.is_not(None))
                    )
                    assert marked == 0
    off, on = dumps
    assert differences(off, on) == []
    assert off == on
    assert len(off["signals"]) > 20
    assert off["tickets"]
