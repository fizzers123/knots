"""Flows: Jupyter notebooks for one step of the data flow (KNOTS D3), or for one
decision of a KNOTS Simple capability (SIMPLE S2).

A data flow ingests a source, normalises it into signals, enriches, correlates or
routes. A **decision flow** (stages ``detect``, ``score``, ``assess``, ``triage``) makes
one decision of a capability, its :class:`DecisionPoint`: it reads the input batch KNOTS
builds and read-only lookups, and emits typed decision records
(``vibesoar_contracts.decisions``); the platform acts on them under policy.
Platform admins write flows, analysts do not (segregation of duties). Flows are versioned
in git: every commit that changes a flow becomes a version (``syncFlowVersions``, behind
the ``FlowRepository`` interface). A version is deployed to TEST, and another platform
admin, never the commit's author, promotes it to PROD. Every version carries a test that
covers all of its code; no version reaches TEST or PROD without a passing report at
100 % line coverage. PROD runs only the promoted version. A flow has no network, no
secrets and no actions. Runs report counts, timings and errors, never record contents.

Response playbooks for analysts are a different thing: ``vibesoar_contracts.playbooks``.
"""

from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import ConnectorId, NotebookId, Sha256Hex, Slug, UserId, Uuid

_CAPS = "|".join(c.value for c in Capability)
FLOW_REPOSITORY_PATH = (
    rf"^(flows/[a-z0-9][a-z0-9_-]{{0,63}}/"
    rf"|capabilities/({_CAPS})/((silver|gold|decide|enrich)/)?[a-z][a-z0-9]*(-[a-z0-9]+)*\.ipynb)$"
)
"""A flow's folder in ``flows/``, or its notebook (a moved flow, a new Silver or Gold
notebook: ``vibesoar_db`` 0027's ``ck_flows_repository_path``), in its kind's folder since
FT-012 (migration 0041); a row the sync has not seen since the move keeps the flat path."""

MAX_NOTE = 2000
MAX_CELLS = 500
MAX_CELL_TEXT = 100_000
MAX_IMAGE_BASE64 = 2_000_000
MAX_TEST_TEXT = 200_000
REQUIRED_COVERAGE = 100.0

CommitSha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")]
"""A git commit ID (SHA-1, or SHA-256 for SHA-256 repositories), lower case."""

BranchName = Annotated[
    str,
    StringConstraints(max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9_/-]*(\.[A-Za-z0-9_/-]+)*$"),
]
"""A git branch name, for example ``main`` or ``flow/defender-xdr-evidence``."""


class FlowStage(StrEnum):
    INGEST = "ingest"
    NORMALISE = "normalise"
    ENRICH = "enrich"
    CORRELATE = "correlate"
    ROUTE = "route"
    DETECT = "detect"
    """Decision: rules over signals; emits detections (``emit_detection``)."""
    SCORE = "score"
    """Decision: a risk score 0 to 100 with its factors (``emit_score``), e.g. UEBA."""
    ASSESS = "assess"
    """Decision: a verdict with findings on a proposal (``emit_assessment``): a firewall
    change, an access request, a vulnerability's priority."""
    TRIAGE = "triage"
    """Decision: a verdict on a reported item (``emit_verdict``), e.g. a reported mail."""


DATA_STAGES = frozenset(
    {FlowStage.INGEST, FlowStage.NORMALISE, FlowStage.ENRICH, FlowStage.CORRELATE, FlowStage.ROUTE}
)
"""Stages of the data flow: one flow per source and stage slot (LR-3)."""
DECISION_STAGES = frozenset({FlowStage.DETECT, FlowStage.SCORE, FlowStage.ASSESS, FlowStage.TRIAGE})
"""Stages of decision flows (SIMPLE S2): one flow per decision point (LR-3)."""


class FlowLayer(StrEnum):
    """Bronze, Silver or Gold (ADR 0019, LAYERS L1). **Derived** from the stage
    (:data:`STAGE_LAYERS`), never stored or authored: a flow cannot claim a layer."""

    BRONZE = "bronze"
    """What the connectors fetched, raw. No flow stage produces it: the connector
    definitions (ADR 0018) and the signal intake do (LAYERS L2)."""
    SILVER = "silver"
    """What KNOTS made of it: signals, resolved entities and edges, the inventory."""
    GOLD = "gold"
    """What people work on and what KNOTS decided: work items, decisions, context."""


STAGE_LAYERS: dict[FlowStage, FlowLayer] = {
    FlowStage.INGEST: FlowLayer.SILVER,
    FlowStage.NORMALISE: FlowLayer.SILVER,
    FlowStage.ENRICH: FlowLayer.GOLD,
    FlowStage.CORRELATE: FlowLayer.GOLD,
    FlowStage.ROUTE: FlowLayer.GOLD,
    FlowStage.DETECT: FlowLayer.GOLD,
    FlowStage.SCORE: FlowLayer.GOLD,
    FlowStage.ASSESS: FlowLayer.GOLD,
    FlowStage.TRIAGE: FlowLayer.GOLD,
}
"""The output layer of every stage (ADR 0019 section 1). Every ``FlowStage`` has one; a
test fails if a new stage has none. ``ingest`` is retired for new flows (LAYERS L2), and
``enrich`` is Gold because it enriches work items (LAYERS L3)."""
SILVER_STAGES = frozenset(s for s, layer in STAGE_LAYERS.items() if layer is FlowLayer.SILVER)
"""Stages whose flows turn Bronze into Silver: one flow per source (``ingest`` and
``normalise`` are one slot)."""
GOLD_STAGES = frozenset(s for s, layer in STAGE_LAYERS.items() if layer is FlowLayer.GOLD)
"""Stages whose flows write or decide on Gold: enrichment and every decision flow."""
RETIRED_STAGES = frozenset({FlowStage.INGEST})
"""Stages a **new** flow may not have (LAYERS L2): the sync refuses it (409
``stage_retired``) and ``knots.notebook`` reports it, so ``make flow-test`` says so at once.
A flow registered before keeps its stage."""


def layer_of(stage: FlowStage) -> FlowLayer:
    """The layer a flow of ``stage`` writes (:data:`STAGE_LAYERS`)."""
    return STAGE_LAYERS[stage]


class DecisionPoint(StrEnum):
    """One decision a KNOTS Simple capability delegates to a decision flow. A decision
    flow names exactly one (``metadata.knots.decisionPoint``), and at most one flow runs
    per point in PROD. Its stage and capability are fixed (:data:`DECISION_POINT_STAGES`);
    the record shapes, verdicts and subjects are in ``vibesoar_contracts.decisions``."""

    UEBA_USER_RISK = "ueba_user_risk"
    """KNOTS Simple UEBA (SM-010): the insider-risk score of a user."""
    FIREWALL_CHANGE_RISK = "firewall_change_risk"
    """KNOTS Simple Firewall Rule Management (SM-011): the risk of a firewall change."""
    FIREWALL_RECERTIFICATION = "firewall_recertification"
    """KNOTS Simple Firewall Rule Management (SM-011): is a rule due for review?"""
    IDENTITY_SOD = "identity_sod"
    """KNOTS Simple Identity Governance (SM-012): SoD and entitlement check of a request."""
    IDENTITY_JML = "identity_jml"
    """KNOTS Simple Identity Governance (SM-012): proposed joiner/mover/leaver changes."""
    DETECTION_RULES = "detection_rules"
    """KNOTS Simple Detection (SM-013): the built-in rules over signals."""
    PHISHING_TRIAGE = "phishing_triage"
    """KNOTS Simple Phishing Triage (SM-014): the verdict on a reported mail."""
    VULNERABILITY_PRIORITY = "vulnerability_priority"
    """KNOTS Simple Vulnerability Prioritisation (SM-020): priority and SLA."""
    SAMPLE_SCORE = "sample_score"
    """The sample decision flow (``flows/simple-sample-score``, SM-001): a minimal score
    flow that proves the life cycle; the template for the KNOTS Simple flows."""


DECISION_POINT_STAGES: dict[DecisionPoint, tuple[Capability, FlowStage]] = {
    DecisionPoint.UEBA_USER_RISK: (Capability.UEBA, FlowStage.SCORE),
    DecisionPoint.FIREWALL_CHANGE_RISK: (Capability.FIREWALL_POLICY, FlowStage.ASSESS),
    DecisionPoint.FIREWALL_RECERTIFICATION: (Capability.FIREWALL_POLICY, FlowStage.ASSESS),
    DecisionPoint.IDENTITY_SOD: (Capability.IDENTITY, FlowStage.ASSESS),
    DecisionPoint.IDENTITY_JML: (Capability.IDENTITY, FlowStage.ASSESS),
    DecisionPoint.DETECTION_RULES: (Capability.DETECTION, FlowStage.DETECT),
    DecisionPoint.PHISHING_TRIAGE: (Capability.DETECTION, FlowStage.TRIAGE),
    DecisionPoint.VULNERABILITY_PRIORITY: (Capability.TICKETING, FlowStage.ASSESS),
    DecisionPoint.SAMPLE_SCORE: (Capability.UEBA, FlowStage.SCORE),
}
"""The capability and stage of every decision point (``Capability`` maps to its decision
flow stages through this table, see ``decisions.capability_stages``)."""


class FlowEnvironment(StrEnum):
    """Where a version is deployed."""

    NONE = "none"
    TEST = "TEST"
    PROD = "PROD"


class RunEnvironment(StrEnum):
    TEST = "TEST"
    PROD = "PROD"


class FlowVersionStatus(StrEnum):
    DRAFT = "draft"
    """Registered from a commit; the test has not run, failed or did not cover all code."""
    TESTED = "tested"
    """The test passed at 100 % coverage; not deployed."""
    IN_TEST = "in_test"
    """Deployed to TEST; runs on synthetic batches, waits for promotion."""
    IN_PROD = "in_prod"
    """Promoted to PROD by another platform admin; the version PROD runs."""
    DEGRADED = "degraded"
    """Still the version PROD runs, but a canary failed after its promotion (LIVE L10).
    Any platform admin may roll back to the previous PROD version."""
    RETIRED = "retired"


class FlowRunStatus(StrEnum):
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


FINISHED_RUN_STATUSES = frozenset(
    {FlowRunStatus.SUCCEEDED, FlowRunStatus.FAILED, FlowRunStatus.TIMED_OUT}
)
_ENVIRONMENT_OF_STATUS = {
    FlowVersionStatus.DRAFT: FlowEnvironment.NONE,
    FlowVersionStatus.TESTED: FlowEnvironment.NONE,
    FlowVersionStatus.IN_TEST: FlowEnvironment.TEST,
    FlowVersionStatus.IN_PROD: FlowEnvironment.PROD,
    FlowVersionStatus.DEGRADED: FlowEnvironment.PROD,
    FlowVersionStatus.RETIRED: FlowEnvironment.NONE,
}
IN_PROD_STATUSES = frozenset({FlowVersionStatus.IN_PROD, FlowVersionStatus.DEGRADED})
"""The statuses of the version PROD runs: at most one per flow."""
_NEEDS_SUFFICIENT_TEST = frozenset(
    {
        FlowVersionStatus.TESTED,
        FlowVersionStatus.IN_TEST,
        FlowVersionStatus.IN_PROD,
        FlowVersionStatus.DEGRADED,
    }
)


class NotebookCellType(StrEnum):
    MARKDOWN = "markdown"
    CODE = "code"
    RAW = "raw"


class NotebookOutputKind(StrEnum):
    TEXT = "text"
    IMAGE = "image"
    ERROR = "error"


class FlowTestReport(ContractModel):
    """The result of running a version's test in the flow sandbox on synthetic data."""

    passed: bool
    tests_run: int = Field(ge=0)
    tests_failed: int = Field(default=0, ge=0)
    coverage_percent: float = Field(ge=0, le=100, description="Line coverage of every code cell.")
    uncovered_lines: list[str] = Field(
        default_factory=list,
        max_length=500,
        description="``cell <index>: line <n>`` for each line the test did not run.",
    )
    summary: str = Field(default="", max_length=5000, description="Test output, synthetic data.")
    ran_at: AwareDatetime

    @property
    def sufficient(self) -> bool:
        """Passing tests at full coverage: the only report that allows deploy and promotion."""
        return self.passed and self.coverage_percent >= REQUIRED_COVERAGE

    @model_validator(mode="after")
    def _consistent(self) -> "FlowTestReport":
        if self.tests_failed > self.tests_run:
            msg = "more failed tests than tests run"
            raise ValueError(msg)
        if self.passed and (self.tests_run == 0 or self.tests_failed > 0):
            msg = "a passing report ran tests and none failed"
            raise ValueError(msg)
        return self


class FlowVersion(ContractModel):
    """One git commit of a flow: the notebook and its test, by hash."""

    version: int = Field(ge=1)
    commit_sha: CommitSha
    branch: BranchName
    notebook_sha256: Sha256Hex
    test_sha256: Sha256Hex
    test_report: FlowTestReport | None = Field(
        default=None, description="Absent until the test has run."
    )
    author: UserId = Field(description="The commit's author; never promotes it to PROD.")
    committed_at: AwareDatetime
    environment: FlowEnvironment = FlowEnvironment.NONE
    deployed_by: UserId | None = Field(default=None, description="Who deployed it to TEST.")
    deployed_at: AwareDatetime | None = None
    promoted_by: UserId | None = Field(default=None, description="Who promoted it to PROD.")
    promoted_at: AwareDatetime | None = None
    status: FlowVersionStatus
    degraded_at: AwareDatetime | None = Field(
        default=None,
        description="When a canary failed after this version's promotion (LIVE L10). Kept "
        "after a rollback, so a once degraded version is never a rollback target.",
    )
    degraded_canary_run_id: Uuid | None = Field(
        default=None, description="The failing canary run that marked it degraded."
    )
    restored_by: UserId | None = Field(
        default=None,
        description="The platform admin who last rolled PROD back to this version. The "
        "original promotion (``promotedBy``) stays its four-eyes approval.",
    )
    restored_at: AwareDatetime | None = None
    layer: FlowLayer | None = Field(
        default=None,
        description="Read only: the layer of its flow, derived from the flow's stage "
        "(``STAGE_LAYERS``, LAYERS L1). Set on every version of a ``Flow``; absent where a "
        "version is shown without its flow.",
        json_schema_extra={"readOnly": True},
    )
    notebook_id: NotebookId | None = Field(
        default=None,
        description="Read only: the notebook that continues this flow's history (ADR 0021, "
        "ND13); absent before the move.",
        json_schema_extra={"readOnly": True},
    )
    capability_id: Capability | None = Field(
        default=None,
        description="Read only: the capability whose folder holds that notebook.",
        json_schema_extra={"readOnly": True},
    )

    @model_validator(mode="after")
    def _environments_and_four_eyes(self) -> "FlowVersion":
        if (self.deployed_by is None) != (self.deployed_at is None):
            msg = "deployed_by and deployed_at are set together"
            raise ValueError(msg)
        if (self.promoted_by is None) != (self.promoted_at is None):
            msg = "promoted_by and promoted_at are set together"
            raise ValueError(msg)
        if self.promoted_by is not None and self.promoted_by == self.author:
            msg = "the author of a commit cannot promote it to PROD"
            raise ValueError(msg)
        if self.environment is not _ENVIRONMENT_OF_STATUS[self.status]:
            msg = f"a {self.status.value} version is deployed to {self.environment.value}"
            raise ValueError(msg)
        sufficient = self.test_report is not None and self.test_report.sufficient
        if self.status in _NEEDS_SUFFICIENT_TEST and not sufficient:
            msg = f"a {self.status.value} version has a passing test report at 100 % coverage"
            raise ValueError(msg)
        if self.status is FlowVersionStatus.DRAFT and sufficient:
            msg = "a version with a sufficient test report is tested, not draft"
            raise ValueError(msg)
        deployed = self.status is FlowVersionStatus.IN_TEST or self.status in IN_PROD_STATUSES
        undeployed = self.status in (FlowVersionStatus.DRAFT, FlowVersionStatus.TESTED)
        if (deployed and self.deployed_by is None) or (undeployed and self.deployed_by):
            msg = "deployed_by is set for versions in TEST or PROD, not before"
            raise ValueError(msg)
        if self.status in IN_PROD_STATUSES and self.promoted_by is None:
            msg = "a version in PROD names who promoted it"
            raise ValueError(msg)
        if (undeployed or self.status is FlowVersionStatus.IN_TEST) and self.promoted_by:
            msg = "only a version in PROD (or retired from it) has been promoted"
            raise ValueError(msg)
        self._degraded_and_restored()
        return self

    def _degraded_and_restored(self) -> None:
        _notebook(self.notebook_id, self.capability_id)
        if (self.degraded_at is None) != (self.degraded_canary_run_id is None):
            msg = "degraded_at and degraded_canary_run_id are set together"
            raise ValueError(msg)
        if (self.status is FlowVersionStatus.DEGRADED) and self.degraded_at is None:
            msg = "a degraded version names the canary run that failed"
            raise ValueError(msg)
        if self.degraded_at is not None and self.status not in (
            FlowVersionStatus.DEGRADED,
            FlowVersionStatus.RETIRED,
        ):
            msg = "only a degraded version, or one retired after it, has degraded_at"
            raise ValueError(msg)
        if (self.restored_by is None) != (self.restored_at is None):
            msg = "restored_by and restored_at are set together"
            raise ValueError(msg)
        if self.restored_by is not None and self.promoted_by is None:
            msg = "only a version that was promoted before can be restored to PROD"
            raise ValueError(msg)


class Flow(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    stage: FlowStage
    layer: FlowLayer | None = Field(
        default=None,
        description="Read only: derived from the stage (``STAGE_LAYERS``, LAYERS L1), never "
        "authored. Always set in an answer; a value that is not the stage's layer is refused.",
        json_schema_extra={"readOnly": True},
    )
    notebook_id: NotebookId | None = Field(
        default=None,
        description="Read only: the notebook that continues this flow's history (ADR 0021, "
        "ND13); absent before the move.",
        json_schema_extra={"readOnly": True},
    )
    capability_id: Capability | None = Field(
        default=None,
        description="Read only: the capability whose folder holds that notebook.",
        json_schema_extra={"readOnly": True},
    )
    source_id: ConnectorId | None = Field(
        default=None, description="The source it ingests or normalises, if any."
    )
    decision_point: DecisionPoint | None = Field(
        default=None,
        description="Decision flows only: the decision it makes (one flow per point).",
    )
    description: str = Field(default="", max_length=2000)
    repository_path: str = Field(
        pattern=FLOW_REPOSITORY_PATH,
        description="Folder with ``flow.ipynb`` and ``test_flow.py``, or the notebook that "
        "continues the flow or is a flow kind's own "
        "(``capabilities/<capability>/<folder>/<stem>.ipynb``, "
        "ND13; the database's ``ck_flows_repository_path``).",
    )
    enabled: bool = Field(description="On: PROD runs the promoted version.")
    test_version: int | None = Field(default=None, ge=1, description="The version in TEST.")
    prod_version: int | None = Field(
        default=None, ge=1, description="The version in PROD (``in_prod`` or ``degraded``)."
    )
    rollback_version: int | None = Field(
        default=None,
        ge=1,
        description="The version a rollback would return to (``previous_prod_version``), "
        "offered while the version in PROD is degraded (LIVE L10).",
    )
    versions: list[FlowVersion] = Field(default_factory=list, max_length=500)

    @model_validator(mode="before")
    @classmethod
    def _derive_layer(cls, data: object) -> object:
        """Fill ``layer`` of the flow and of its versions from the stage (LAYERS L1). An
        unknown stage is left as it is: the field validation reports it."""
        if not isinstance(data, dict):
            return data
        stage = data.get("stage")
        try:
            layer = STAGE_LAYERS[FlowStage(stage)] if isinstance(stage, str) else None
        except ValueError:
            layer = None
        if layer is None:
            return data
        derived = dict(data)
        if derived.get("layer") is None:
            derived["layer"] = layer
        versions = derived.get("versions")
        if isinstance(versions, list):
            derived["versions"] = [_version_with_layer(v, layer) for v in versions]
        return derived

    @model_validator(mode="after")
    def _versions(self) -> "Flow":
        _stage_and_point(self.stage, self.decision_point, self.source_id)
        _notebook(self.notebook_id, self.capability_id)
        if self.layer is not STAGE_LAYERS[self.stage]:
            msg = "the layer is derived from the stage and cannot be set otherwise"
            raise ValueError(msg)
        if any(v.layer is not self.layer for v in self.versions):
            msg = "every version has its flow's layer"
            raise ValueError(msg)
        numbers = [v.version for v in self.versions]
        if numbers != sorted(set(numbers)):
            msg = "versions are unique and in ascending order"
            raise ValueError(msg)
        for environment, statuses, pointer in (
            ("TEST", frozenset({FlowVersionStatus.IN_TEST}), self.test_version),
            ("PROD", IN_PROD_STATUSES, self.prod_version),
        ):
            deployed = [v.version for v in self.versions if v.status in statuses]
            if deployed != ([] if pointer is None else [pointer]):
                msg = f"exactly the version in {environment} is named, and at most one"
                raise ValueError(msg)
        if self.rollback_version is not None:
            degraded = [v for v in self.versions if v.status is FlowVersionStatus.DEGRADED]
            target = next((v for v in self.versions if v.version == self.rollback_version), None)
            if not degraded or target is None or target.status is not FlowVersionStatus.RETIRED:
                msg = "rollback_version names a retired version while PROD runs a degraded one"
                raise ValueError(msg)
        if self.enabled and self.prod_version is None:
            msg = "an enabled flow has a version in PROD"
            raise ValueError(msg)
        return self


def _notebook(notebook_id: str | None, capability_id: Capability | None) -> None:
    if (notebook_id is None) != (capability_id is None):
        msg = "notebook_id and capability_id are set together"
        raise ValueError(msg)
    if (
        notebook_id is not None
        and capability_id is not None
        and (notebook_id.split("/", 1)[0] != capability_id.value)
    ):
        msg = "the notebook is in the capability's folder"
        raise ValueError(msg)


def _version_with_layer(version: object, layer: FlowLayer) -> object:
    if isinstance(version, FlowVersion) and version.layer is None:
        return version.model_copy(update={"layer": layer})
    if isinstance(version, dict) and version.get("layer") is None:
        return {**version, "layer": layer}
    return version


def _stage_and_point(stage: FlowStage, point: DecisionPoint | None, source_id: str | None) -> None:
    if (stage in DECISION_STAGES) != (point is not None):
        msg = "a decision flow, and only a decision flow, names its decision point"
        raise ValueError(msg)
    if point is not None and DECISION_POINT_STAGES[point][1] is not stage:
        msg = "the decision point belongs to another stage"
        raise ValueError(msg)
    if point is not None and source_id is not None:
        msg = "a decision flow reads no source"
        raise ValueError(msg)


def entered_prod_at(version: FlowVersion) -> AwareDatetime | None:
    """When ``version`` last started to run in PROD: restored, else promoted."""
    return version.restored_at or version.promoted_at


def previous_prod_version(versions: list[FlowVersion]) -> FlowVersion | None:
    """The version a rollback returns to (LIVE L10): the retired version that ran in PROD
    most recently and never failed a canary. ``None`` if there is none."""
    candidates = [
        v
        for v in versions
        if v.status is FlowVersionStatus.RETIRED
        and v.promoted_by is not None
        and v.degraded_at is None
    ]
    dated = [(at, v.version, v) for v in candidates if (at := entered_prod_at(v)) is not None]
    return max(dated, key=lambda item: (item[0], item[1]))[2] if dated else None


class FlowVersionRef(ContractModel):
    flow_id: Slug
    version: int = Field(ge=1)
    commit_sha: CommitSha


class FlowSyncResult(ContractModel):
    """New commits the repository sync registered as versions."""

    synced_at: AwareDatetime
    head_commit_sha: CommitSha
    registered: list[FlowVersionRef] = Field(default_factory=list, max_length=500)


class FlowDeploy(ContractModel):
    """Deploy a version to TEST. The commit is named again, so a stale view deploys nothing."""

    commit_sha: CommitSha
    note: str = Field(default="", max_length=MAX_NOTE)


class FlowPromote(ContractModel):
    """Promote the version in TEST to PROD. The promoter confirms the hashes they reviewed."""

    commit_sha: CommitSha
    notebook_sha256: Sha256Hex
    test_sha256: Sha256Hex
    note: str = Field(min_length=1, max_length=MAX_NOTE)
    reviewed_shadow_run_ids: list[Uuid] = Field(
        default_factory=list,
        max_length=50,
        description="The shadow runs whose diff the promoter saw on the promote page (LIVE "
        "L8). Only these count towards the shadow batches the gate requires.",
    )

    @model_validator(mode="after")
    def _unique(self) -> "FlowPromote":
        if len(set(self.reviewed_shadow_run_ids)) != len(self.reviewed_shadow_run_ids):
            msg = "reviewed_shadow_run_ids must be unique"
            raise ValueError(msg)
        return self


class FlowRollback(ContractModel):
    """Roll PROD back to the previous PROD version (LIVE L10). Any platform admin, once
    the version in PROD is ``degraded``; the version is named again, so a stale view rolls
    back nothing."""

    from_version: int = Field(ge=1, description="The degraded version PROD runs now.")
    to_version: int = Field(ge=1, description="The previous PROD version it returns to.")
    reason: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode="after")
    def _different(self) -> "FlowRollback":
        if self.from_version == self.to_version:
            msg = "a rollback goes to another version"
            raise ValueError(msg)
        return self


class FlowToggle(ContractModel):
    """Body of enable and disable: the reason, kept in the audit trail."""

    reason: str = Field(min_length=1, max_length=2000)


class FlowRunQuery(ContractModel):
    environment: RunEnvironment | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class FlowRun(ContractModel):
    """One run of a flow: counts, timings and errors, never record contents."""

    id: Uuid
    flow_id: Slug
    version: int = Field(ge=1)
    environment: RunEnvironment
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    status: FlowRunStatus
    input_count: int = Field(ge=0)
    output_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0, description="Emitted records that broke the schema.")
    error_summary: str | None = Field(
        default=None,
        max_length=500,
        description="Error classes and counts only; never record contents.",
    )

    @model_validator(mode="after")
    def _times(self) -> "FlowRun":
        finished = self.status in FINISHED_RUN_STATUSES
        if finished != (self.ended_at is not None):
            msg = "ended_at is set exactly when the run has finished"
            raise ValueError(msg)
        if self.ended_at is not None and self.ended_at < self.started_at:
            msg = "ended_at is before started_at"
            raise ValueError(msg)
        return self


class NotebookOutput(ContractModel):
    kind: NotebookOutputKind
    text: str = Field(default="", max_length=MAX_CELL_TEXT, description="Plain text.")
    image_png_base64: str | None = Field(
        default=None,
        max_length=MAX_IMAGE_BASE64,
        pattern=r"^[A-Za-z0-9+/]+={0,2}$",
        description="A PNG image; no other image type, never SVG or HTML.",
    )

    @model_validator(mode="after")
    def _image(self) -> "NotebookOutput":
        if (self.kind is NotebookOutputKind.IMAGE) != (self.image_png_base64 is not None):
            msg = "image outputs, and only they, carry image_png_base64"
            raise ValueError(msg)
        return self


class NotebookCell(ContractModel):
    index: int = Field(ge=0)
    cell_type: NotebookCellType
    source: str = Field(max_length=MAX_CELL_TEXT, description="Plain text, never rendered raw.")
    html: str = Field(
        default="", description="Markdown cells only: server-rendered, sanitized HTML (NFR-11)."
    )
    outputs: list[NotebookOutput] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _kinds(self) -> "NotebookCell":
        if self.cell_type is not NotebookCellType.MARKDOWN and self.html:
            msg = "only markdown cells carry html"
            raise ValueError(msg)
        if self.cell_type is not NotebookCellType.CODE and self.outputs:
            msg = "only code cells have outputs"
            raise ValueError(msg)
        return self


class RenderedNotebook(ContractModel):
    notebook_sha256: Sha256Hex
    cells: list[NotebookCell] = Field(max_length=MAX_CELLS)


class FlowVersionContent(ContractModel):
    """A version as reviewers read it: the notebook rendered read-only, and the test."""

    flow_id: Slug
    version: int = Field(ge=1)
    notebook: RenderedNotebook
    commit_sha: CommitSha
    test_sha256: Sha256Hex
    test_source: str = Field(max_length=MAX_TEST_TEXT, description="Plain text.")
