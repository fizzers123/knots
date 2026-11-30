"""A flow kind's notebook is named in the flow's answer (ND13, NB-071): the moved flow
keeps its id and its versions are the notebook's, so a page that lists flows (the home
page's "waiting for your promotion", the canaries) can open the notebook that holds
them. A flow from ``flows/`` names none."""

from vibesoar_api.flows.service import flow_of
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import FlowStage
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db

NOTEBOOK_PATH = "capabilities/detection/silver/silver-defender-xdr.ipynb"


def _flow(**notebook: object) -> db.Flow:
    return db.Flow(
        id="defender-xdr",
        name="silver-defender-xdr",
        stage=FlowStage.NORMALISE,
        source_id="defender-xdr",
        description="",
        repository_path=NOTEBOOK_PATH if notebook else "flows/defender-xdr/",
        enabled=False,
        **notebook,
    )


def test_a_moved_flow_names_its_notebook() -> None:
    flow = flow_of(
        _flow(
            capability_id=Capability.DETECTION,
            notebook_kind=NotebookKind.SILVER,
            notebook_stem="silver-defender-xdr",
        ),
        [],
    )
    assert flow.notebook_id == "detection/silver-defender-xdr"
    assert flow.capability_id is Capability.DETECTION
    assert flow.model_dump(by_alias=True)["notebookId"] == "detection/silver-defender-xdr"


def test_a_flow_of_flows_names_no_notebook() -> None:
    flow = flow_of(_flow(), [])
    assert flow.notebook_id is None
    assert flow.capability_id is None
