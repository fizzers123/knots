"""LY-001 (ADR 0019, LAYERS L2): the sync refuses a new flow with a retired stage.

``ingest`` is Silver like ``normalise`` and retired for new flows: the sync answers 409
``stage_retired`` and registers nothing; the notebook check says so as well, so
``make flow-test`` names it before anyone syncs.
"""

import json

import httpx
from knots.notebook import RETIRED_STAGES as NOTEBOOK_RETIRED_STAGES
from knots.notebook import Notebook
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.flows import RETIRED_STAGES
from vibesoar_db.models import Flow as FlowRow
from vibesoar_db.models import FlowVersion as FlowVersionRow

from .conftest import ROOT, Repo, outbox_count, outbox_since
from .test_flows import XDR

RETIRED = "defender-xdr-ingest"


def _ingest_notebook() -> bytes:
    document = json.loads((ROOT / "flows" / XDR / "flow.ipynb").read_bytes())
    document["metadata"]["knots"]["stage"] = "ingest"
    return json.dumps(document, indent=1).encode()


def _retired_flow(repo: Repo) -> None:
    repo.write(RETIRED, "flow.ipynb", _ingest_notebook())
    repo.write(RETIRED, "test_flow.py", (ROOT / "flows" / XDR / "test_flow.py").read_bytes())


def test_the_notebook_check_and_the_contract_name_the_same_retired_stages() -> None:
    assert {s.value for s in RETIRED_STAGES} == NOTEBOOK_RETIRED_STAGES


def test_the_notebook_check_names_a_retired_stage() -> None:
    problems = Notebook.parse(_ingest_notebook()).lint()
    assert any("stage_retired" in p for p in problems)
    assert Notebook.parse((ROOT / "flows" / XDR / "flow.ipynb").read_bytes()).lint() == []


async def test_sync_refuses_a_new_flow_with_a_retired_stage(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    _retired_flow(repo)
    repo.commit("A new flow with the retired stage ingest")
    before = await outbox_count(session)
    refused = await client.post("/flows/sync")
    assert refused.status_code == 409
    details = refused.json()["details"]
    assert (details["reason"], details["flowId"], details["stage"]) == (
        "stage_retired",
        RETIRED,
        "ingest",
    )
    for table, column in ((FlowRow, FlowRow.id), (FlowVersionRow, FlowVersionRow.flow_id)):
        found = await session.scalar(
            select(func.count()).select_from(table).where(column == RETIRED)
        )
        assert found == 0
    assert await outbox_since(session, before) == []


async def test_a_normalise_flow_still_syncs(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    repo.copy_flow(XDR)
    repo.commit("Defender XDR flow")
    response = await client.post("/flows/sync")
    assert response.status_code == 200, response.text
    stage = await session.scalar(select(FlowRow.stage).where(FlowRow.id == XDR))
    assert stage is not None
    assert stage.value == "normalise"
