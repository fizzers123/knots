"""NB-080: the cursor is KNOTS' (ND5), also the ``since`` a Bronze intake notebook sends.

A notebook that fetched with a ``since`` of its own (``max(cursor, now - 60 s)``, or a time
ahead) would leave the items before it unfetched: never sealed, so invisible to every drop
control (the read shadow's short windows, the unaccounted scan, staleness), while the
intake's cursor moved past them. The port refuses any ``since`` other than the tick's with
the guardrail code ``cursor_ahead``, which fails the tick even when the notebook catches it:
nothing is sent, nothing is sealed and the cursor stays."""

from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from vibesoar_worker.signals import normalisers

from .notebook_support import fresh_database, needs_sandbox, rows
from .support import NOW
from .test_notebook_intake import _one_source, publish, xdr_alert

pytestmark = needs_sandbox

OWN_SINCE: Final = """import knots

tick = knots.tick()
try:
    knots.fetch("alerts_v2", since="{since}")
except Exception:
    pass
"""


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


@pytest.mark.parametrize(
    "since",
    [
        pytest.param(NOW - timedelta(seconds=60), id="a-window-of-its-own"),
        pytest.param(NOW + timedelta(hours=1), id="ahead"),
    ],
)
async def test_a_since_other_than_the_ticks_is_refused_and_the_cursor_stays(
    tmp_path: Path, secrets_file: Path, since: datetime
) -> None:
    """The tick fails on a guardrail, so nothing is fetched."""
    code = OWN_SINCE.replace("{since}", since.isoformat())
    with fresh_database() as url:
        intake, runtime, sources, engine, _clock = await _one_source(
            tmp_path, secrets_file, url, code
        )
        try:
            moment = NOW - timedelta(minutes=30)
            publish(sources, xdr_alert("da-own-since", moment), moment, "own-since")
            [report] = await intake.poll_once()
            assert report.error is not None
            assert report.error == "PermanentConnectorError"
            assert report.stored == 0
            assert await rows(engine, "SELECT * FROM signal_source_cursors") == []
            assert await rows(engine, "SELECT * FROM bronze_events") == []
            assert await rows(engine, "SELECT * FROM bronze_outcomes") == []
        finally:
            await runtime.aclose()
            await engine.dispose()
