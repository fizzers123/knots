"""Sandbox kinds (today ANY.RUN): detonate a file; an analysis report. Params models moved
verbatim from ``vibesoar_connectors_mock.anyrun``.
"""

from typing import Literal

from pydantic import Field, model_validator

from vibesoar_connector_sdk.catalog import ActionParams
from vibesoar_connector_sdk.kinds.base import ActionKind, QueryKind, QueryParams, ResultItem
from vibesoar_contracts.enums import Capability, RiskClass

SHA256 = r"^[0-9a-f]{64}$"
TASK_ID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


class SubmitFileParams(ActionParams):
    sha256: str = Field(pattern=SHA256)
    file_name: str = Field(min_length=1, max_length=255, pattern=r"^[^\\/:*?\"<>|]+$")
    environment: Literal["win10-x64", "win11-x64"] = "win11-x64"
    network: Literal["vpn-isolated", "no-network"] = "vpn-isolated"

    def targets(self) -> list[str]:
        return [f"file:{self.sha256}"]


class AnalysisQuery(QueryParams):
    sha256: str | None = Field(default=None, pattern=SHA256)
    task_id: str | None = Field(default=None, pattern=TASK_ID)

    @model_validator(mode="after")
    def _one_key(self) -> "AnalysisQuery":
        if (self.sha256 is None) == (self.task_id is None):
            msg = "give exactly one of sha256 or taskId"
            raise ValueError(msg)
        return self


class Analysis(ResultItem):
    """``analysis``: enrichment (file section)."""

    verdict: str | None = None
    score: int | None = None
    threat_name: str | None = None
    report_ref: str | None = None


SUBMIT_FILE = ActionKind(
    id="sandbox.submit_file",
    capability=Capability.SANDBOX,
    title="Detonate file in sandbox",
    params_model=SubmitFileParams,
    risk_floor=RiskClass.LOW,
    timeout_ceiling_seconds=300,
)

ANALYSIS = QueryKind(
    namespace="sandbox", name="analysis", params_model=AnalysisQuery, result_model=Analysis
)

ACTIONS = (SUBMIT_FILE,)
QUERIES = (ANALYSIS,)
