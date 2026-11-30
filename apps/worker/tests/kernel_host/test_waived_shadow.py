"""AN-048 on a scratch database: once a read shadow waiver is approved, the API ends the
candidate's running shadow row (``aborted``, ``waiver_steps.decide_waiver``) and the worker
no longer reads that candidate on the PROD instance. The kernel code is unchanged: it reads
``running`` rows only (``kernels.shadow.running_candidates``)."""

from collections.abc import Callable
from pathlib import Path

from sqlalchemy import func, update
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_contracts.connector_content import ConnectorShadowStatus
from vibesoar_db import models as db
from vibesoar_worker.kernels.shadow import running_candidates

from .conftest import Sessions, needs_sandbox, system
from .shadow_support import FILTERED, GRAPH_RECORD, commit_folder, write_folder
from .test_bronze_shadow_rows import STORAGE_ID, XDR, insert_versions

pytestmark = needs_sandbox


async def test_an_approved_waiver_ends_the_candidates_shadow_in_the_worker(
    tmp_path: Path, new_engine: Callable[[], AsyncEngine], owner: Sessions
) -> None:
    """The approval is written as the API writes it: as ``app_rw`` may, the result
    columns of the row."""
    repo = tmp_path / "content"
    candidate = write_folder(
        repo / "capabilities", XDR, edit={"alerts_v2": FILTERED}, record={"alerts_v2": GRAPH_RECORD}
    )["bronze-defender-xdr"]
    commit = commit_folder(repo)
    _prod_id, candidate_id, run_id = await insert_versions(owner, candidate, commit)
    sessions = system(new_engine())
    async with sessions() as session:
        assert [r.connector_id for r in await running_candidates(session)] == [STORAGE_ID]
    async with owner() as session, session.begin():
        await session.execute(
            update(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.id == run_id)
            .values(status=ConnectorShadowStatus.ABORTED, ended_at=func.now())
        )
    async with sessions() as session:
        assert [r for r in await running_candidates(session) if r.version_id == candidate_id] == []
