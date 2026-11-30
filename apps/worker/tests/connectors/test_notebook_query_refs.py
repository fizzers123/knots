"""NB-024 (part 4): a requests notebook's answer notes the sealed item ids it cited into the
open ``recording_seal`` (ND8), so enrichment can keep them with its context section. Real
sandboxed kernels, as NB-021's tests: every cited id is a Bronze row of step ``request``
sealed by this query, each once, in the order cited; a query outside a recording answers
the same and notes nothing."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import NotebookConnector, recording_seal

from .notebook_support import (
    app_rw,
    fed_world,
    fresh_database,
    needs_sandbox,
    notebook_loader,
    rows,
    write_capabilities,
)
from .support import Recorder

pytestmark = needs_sandbox

IDS = ["defender-endpoint"]
PARAMS: dict[str, JsonValue] = {"deviceId": "device:laptop-zh-0412"}


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    with fresh_database() as url:
        built = app_rw(url)
        yield built
        await built.dispose()


async def test_a_requests_answer_notes_its_sealed_refs_in_the_recording(
    tmp_path: Path, secrets_file: Path, engine: AsyncEngine
) -> None:
    root = write_capabilities(tmp_path / "capabilities", IDS)
    world = fed_world(secrets_file, tmp_path)
    loader, runtime = notebook_loader(secrets_file, Recorder(world.transport), root, engine)
    try:
        mde = loader.suite()[connectors.SUITE_IDS.index("defender-endpoint")]
        assert isinstance(mde, NotebookConnector)
        outside = await mde.query("device", PARAMS)
        with recording_seal() as recording:
            inside = await mde.query("device", PARAMS)
            again = await mde.query("device", PARAMS)
        assert inside == outside == again
        assert inside.items, "the demo world knows the laptop"
        assert recording.tick is None, "a query is no intake tick"
        assert recording.refs
        assert len(recording.refs) == len(set(recording.refs))

        sealed = await rows(
            engine,
            "SELECT id::text AS id, step, request_name FROM bronze_events "
            "WHERE source_id = 'defender-endpoint'",
        )
        requested = {r["id"] for r in sealed if r["step"] == "request"}
        assert set(recording.refs) <= requested
    finally:
        await runtime.aclose()
