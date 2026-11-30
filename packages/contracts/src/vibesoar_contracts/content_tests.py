"""Continuous testing of flows and automations (LIVE L7 to L10, ADR 0015).

Four levels, all automated:

1. **Unit test**: ``test_flow.py`` at 100 % line coverage (``FlowTestReport``).
2. **Scenario test** (``FlowScenario``, ``ScenarioRun``): raw product events go into an
   isolated TEST tenant of the mock world; the run checks the effects (signals, a work
   item, context sections, automation runs).
3. **Shadow run** (``ShadowRun``): the candidate version runs on PROD batches next to the
   PROD version, without side effects, and is compared record by record.
4. **Canary** (``CanaryRun``): a synthetic event in the canary namespace goes through
   PROD every 15 minutes and after every promotion or rollback.

Reports carry IDs, statuses, counts, durations, expectation IDs and **field names, never
values** (NFR-07): a failure says ``expect: work-item, fields: [priority]``, never what
the priority was. The promotion gate (``PromotionGate``) names every check and its
evidence.
"""

from datetime import timedelta
from enum import StrEnum
from typing import Annotated

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from vibesoar_contracts.automations import AutomationRunStatus
from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.decisions import (
    CatalogKey,
    DecisionStatus,
    RuleId,
    SubjectRef,
    Verdict,
    score_bucket,
)
from vibesoar_contracts.enums import (
    ContextSectionKind,
    ContextStatus,
    Priority,
    RiskClass,
    TicketType,
)
from vibesoar_contracts.flows import CommitSha
from vibesoar_contracts.ids import (
    ConnectorId,
    EntityId,
    FieldName,
    GroupId,
    Sha256Hex,
    Slug,
    TicketId,
    UserId,
    Uuid,
)
from vibesoar_contracts.lint_gate import LintCheckEvidence
from vibesoar_contracts.signals import SignalKind, SignalSeverity

DEFAULT_SHADOW_BATCHES = 3
"""Shadow batches a promotion needs by default (LIVE L8, ``N``)."""
CANARY_INTERVAL_MINUTES = 15
CANARY_TEAM_ID = "knots-canary"
"""System team of canary work items (L9): never an analyst queue, nobody is a member."""
CANARY_IP_RANGE = ("198.51.100.250", "198.51.100.254")
"""Reserved IPv4 addresses of canary events, inclusive (documentation range)."""
CANARY_DOMAIN_PATTERN = r"^canary-[a-z0-9-]{1,50}\.example$"
"""Reserved domains of canary events, for example ``canary-xdr.example``."""
CANARY_KEY_PREFIX = "canary-"
"""Every other entity of a canary event (device, user, mail ...) has a key with this
prefix, for example ``device:canary-ws-01``."""

MAX_FAILURES = 100
MAX_FIELDS = 20
MAX_EXPECTATIONS = 50
MAX_SUMMARY = 500
MAX_RECORDED_DAYS = 7
"""A recorded shadow run reads Bronze batches of at most the last 7 days (LAYERS L8)."""
MAX_SHADOW_BATCHES = 50
"""Batches one shadow run compares at most, live or recorded (LAYERS L8)."""

AUDIT_SCENARIO_RUNS_STARTED = "flow.scenario_runs_started"
AUDIT_SHADOW_RUN_STARTED = "flow.shadow_run_started"
AUDIT_FLOW_DEGRADED = "flow.degraded"
AUDIT_FLOW_ROLLED_BACK = "flow.rolled_back"
AUDIT_CANARY_RUN = "canary.run_finished"
"""Audit event types of this module (``outbox.event_type``)."""

ExpectationId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{1,63}$")]
"""The ID of one expectation inside a scenario, for example ``work-item``."""

PayloadRef = Annotated[str, StringConstraints(pattern=r"^payloads/[a-z0-9][a-z0-9_-]{0,99}\.json$")]
"""A payload file next to the scenario, for example ``payloads/alert-laptop.json``."""

ScenarioPath = Annotated[
    str,
    StringConstraints(
        max_length=300,
        pattern=r"^flows/[a-z0-9][a-z0-9_/-]{0,150}/scenarios/[a-z0-9][a-z0-9_-]{0,63}\.yaml$",
    ),
]
"""Where a scenario lives in the flow repository, for example
``flows/defender-xdr/scenarios/credential-stealer.yaml``. No ``..``: dots only in
``.yaml``."""


class ContentSubject(StrEnum):
    """What a scenario or canary tests."""

    FLOW = "flow"
    AUTOMATION = "automation"


def _one_subject(flow_id: str | None, automation_id: str | None) -> ContentSubject:
    if (flow_id is None) == (automation_id is None):
        msg = "name exactly one of flow_id and automation_id"
        raise ValueError(msg)
    return ContentSubject.FLOW if flow_id is not None else ContentSubject.AUTOMATION


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


def _finished(ended_at: AwareDatetime | None, started_at: AwareDatetime, done: bool) -> None:
    if done != (ended_at is not None):
        msg = "ended_at is set exactly when the run has finished"
        raise ValueError(msg)
    if ended_at is not None and ended_at < started_at:
        msg = "ended_at is before started_at"
        raise ValueError(msg)


class ScenarioInput(ContractModel):
    """One raw product event injected into the TEST tenant of the mock world."""

    product: ConnectorId = Field(description="The mock-world product, e.g. ``defender-xdr``.")
    kind: Slug = Field(description="The vendor event kind, e.g. ``alert`` or ``sign_in``.")
    payload_ref: PayloadRef
    offset_seconds: int = Field(
        default=0, ge=0, le=86_400, description="Event time relative to the scenario start."
    )


class ExpectedSignal(ContractModel):
    id: ExpectationId
    kind: SignalKind
    severity: SignalSeverity | None = None
    entity_refs: list[EntityId] = Field(
        default_factory=list, max_length=50, description="Must all be on the signal."
    )
    title_pattern: str | None = Field(
        default=None, min_length=1, max_length=200, description="A regular expression."
    )
    count: int = Field(default=1, ge=0, le=100, description="Exactly this many signals match.")


class ExpectedWorkItem(ContractModel):
    """The work item the scenario must (or, with ``none``, must not) produce."""

    id: ExpectationId
    none: bool = Field(default=False, description="No work item may be created.")
    type: TicketType | None = None
    priority: Priority | None = None
    assignment_group_id: GroupId | None = None
    tags: list[Slug] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _shape(self) -> "ExpectedWorkItem":
        named = (self.type, self.priority, self.assignment_group_id)
        if self.none and (any(v is not None for v in named) or self.tags):
            msg = "an expectation of no work item names nothing else"
            raise ValueError(msg)
        if not self.none and self.type is None:
            msg = "an expected work item names its type"
            raise ValueError(msg)
        return self


class ExpectedContextSection(ContractModel):
    id: ExpectationId
    kind: ContextSectionKind
    status: ContextStatus = ContextStatus.OK
    non_empty: bool = Field(default=True, description="The section has at least one item.")


class ExpectedAutomationRun(ContractModel):
    id: ExpectationId
    rule_id: Slug
    outcome: AutomationRunStatus
    dry_run: bool = Field(
        default=True, description="In TEST and for ``testing`` items, always a dry run."
    )


class DecisionScenarioInput(ContractModel):
    """One decision a decision-flow scenario asks for: the subject and the context KNOTS
    would build for it (a payload file next to the scenario)."""

    subject: SubjectRef
    context_ref: PayloadRef


class ExpectedDecision(ContractModel):
    """The decision a decision-flow scenario expects for one of its subjects."""

    id: ExpectationId
    subject: SubjectRef
    status: DecisionStatus = Field(
        default=DecisionStatus.DECIDED, description="``decided``: by the flow under test."
    )
    verdict: Verdict | None = None
    risk_class: RiskClass | None = None
    score_min: int | None = Field(default=None, ge=0, le=100)
    score_max: int | None = Field(default=None, ge=0, le=100)
    finding_kinds: list[CatalogKey] = Field(
        default_factory=list, max_length=MAX_FIELDS, description="Must all be found."
    )
    absent_finding_kinds: list[CatalogKey] = Field(
        default_factory=list, max_length=MAX_FIELDS, description="Must not be found."
    )
    factors: list[CatalogKey] = Field(
        default_factory=list, max_length=MAX_FIELDS, description="Scores: factors with points."
    )
    rule_ids: list[RuleId] = Field(
        default_factory=list, max_length=MAX_FIELDS, description="Detections: rules that fire."
    )
    no_detections: bool = Field(default=False, description="Detections: no rule fires.")

    @model_validator(mode="after")
    def _shape(self) -> "ExpectedDecision":
        if (
            self.score_min is not None
            and self.score_max is not None
            and self.score_min > self.score_max
        ):
            msg = "score_min is at most score_max"
            raise ValueError(msg)
        if self.no_detections and self.rule_ids:
            msg = "no_detections names no rules"
            raise ValueError(msg)
        if set(self.finding_kinds) & set(self.absent_finding_kinds):
            msg = "a finding kind is expected or absent, not both"
            raise ValueError(msg)
        return self

    @property
    def outcome(self) -> str:
        """What the scenario proves, coarsely: the verdict, risk class and score bucket
        (decision flows need scenarios with at least two different outcomes)."""
        parts = [
            self.status.value,
            self.verdict.value if self.verdict is not None else "-",
            self.risk_class.value if self.risk_class is not None else "-",
            str(score_bucket(self.score_min)) if self.score_min is not None else "-",
            str(score_bucket(self.score_max)) if self.score_max is not None else "-",
            "none" if self.no_detections else ",".join(sorted(self.rule_ids)) or "-",
        ]
        return "/".join(parts)


RequestRef = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
"""A declared request of a source's Bronze intake notebook (``metadata.knots.requests``)."""
DatasetName = Annotated[str, StringConstraints(pattern=r"^silver\.[a-z][a-z0-9_]{1,63}$")]
GoldDatasetName = Annotated[
    str, StringConstraints(pattern=r"^gold\.[a-z][a-z0-9_]{1,63}\.[a-z][a-z0-9_]{1,63}$")
]
"""``gold.<capability>.<dataset>``: a Gold dataset of a capability's contract."""
ReasonCode = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,39}$")]
ExpectedValue = Annotated[str, StringConstraints(max_length=300)] | int | float | bool | None


class SilverScenarioInput(ContractModel):
    """One item a Silver notebook's scenario reads (NB-036): the declared request of the
    source's Bronze intake notebook that fetched it, and the item as the product's page
    lists it (a payload file next to the scenario). KNOTS maps it with that request's
    declared record (ND2) and seals it, as the broker does, before the notebook reads it."""

    request: RequestRef
    payload_ref: PayloadRef


class ExpectedRecord(ContractModel):
    """Records a Silver notebook's scenario expects in one dataset (NB-036): exactly
    ``count`` records whose top-level ``fields`` all have these values (``count: 0``: none
    may). String values come from the scenario's own input or are short tokens (an enum
    value, an id), enforced by the runner."""

    id: ExpectationId
    dataset: DatasetName
    fields: dict[FieldName, ExpectedValue] = Field(default_factory=dict, max_length=MAX_FIELDS)
    count: int = Field(default=1, ge=0, le=100)


class GoldScenarioInput(ContractModel):
    """One Silver record a Gold notebook's scenario reads (NB-042, for every Gold notebook
    of wave J4): the Silver dataset and its source, as the notebook declares the input, and
    the record as the Silver store holds it (a payload file next to the scenario). KNOTS
    validates it against the Silver contract before the notebook reads it."""

    dataset: DatasetName
    source: ConnectorId
    payload_ref: PayloadRef


class ExpectedGoldRecord(ContractModel):
    """Records a Gold notebook's scenario expects in one Gold dataset (NB-042): exactly
    ``count`` records whose top-level ``fields`` all have these values (``count: 0``: none
    may), after the Gold store's own preparation. String values come from the scenario's
    own input or are short tokens, enforced by the runner."""

    id: ExpectationId
    dataset: GoldDatasetName
    fields: dict[FieldName, ExpectedValue] = Field(default_factory=dict, max_length=MAX_FIELDS)
    count: int = Field(default=1, ge=0, le=100)


class ExpectedRejection(ContractModel):
    """Items a Silver notebook's scenario expects it to reject with ``reason`` (NB-036)."""

    id: ExpectationId
    reason: ReasonCode
    count: int = Field(default=1, ge=0, le=100)


class ScenarioExpectation(ContractModel):
    """Expected effects. Values may only come from the scenario's own input, so nothing
    from PROD can leak into a failure (enforced by the runner, LV-012)."""

    signals: list[ExpectedSignal] = Field(default_factory=list, max_length=MAX_EXPECTATIONS)
    work_item: ExpectedWorkItem | None = None
    context_sections: list[ExpectedContextSection] = Field(
        default_factory=list, max_length=len(ContextSectionKind)
    )
    automation_runs: list[ExpectedAutomationRun] = Field(
        default_factory=list, max_length=MAX_EXPECTATIONS
    )
    decisions: list[ExpectedDecision] = Field(
        default_factory=list,
        max_length=MAX_EXPECTATIONS,
        description="Decision flows only (SIMPLE S3): the decisions they must reach.",
    )
    records: list[ExpectedRecord] = Field(
        default_factory=list,
        max_length=MAX_EXPECTATIONS,
        description="Silver notebooks only (NB-036): the records they must write.",
    )
    rejected: list[ExpectedRejection] = Field(
        default_factory=list,
        max_length=MAX_EXPECTATIONS,
        description="Silver notebooks only (NB-036): the items they must reject.",
    )
    gold_records: list[ExpectedGoldRecord] = Field(
        default_factory=list,
        max_length=MAX_EXPECTATIONS,
        description="Gold notebooks only (NB-042): the Gold records they must emit.",
    )

    @property
    def silver(self) -> bool:
        """Expects what a Silver notebook writes (records, rejected items)."""
        return bool(self.records or self.rejected)

    @property
    def gold(self) -> bool:
        """Expects what a Gold notebook emits (Gold records)."""
        return bool(self.gold_records)

    @property
    def effects(self) -> bool:
        """Expects effects of the data flow (signals, a work item, sections, runs)."""
        return bool(self.signals or self.work_item or self.context_sections or self.automation_runs)

    @model_validator(mode="after")
    def _ids(self) -> "ScenarioExpectation":
        ids = [
            *(e.id for e in self.signals),
            *([self.work_item.id] if self.work_item is not None else []),
            *(e.id for e in self.context_sections),
            *(e.id for e in self.automation_runs),
            *(e.id for e in self.decisions),
            *(e.id for e in self.records),
            *(e.id for e in self.rejected),
            *(e.id for e in self.gold_records),
        ]
        if not ids:
            msg = "a scenario expects at least one effect"
            raise ValueError(msg)
        _unique(ids, "expectation ids")
        _unique([e.kind.value for e in self.context_sections], "context section kinds")
        if self.decisions and self.effects:
            msg = "a scenario expects decisions or data flow effects, not both"
            raise ValueError(msg)
        if self.silver and (self.decisions or self.effects):
            msg = "a Silver scenario expects records and rejected items only"
            raise ValueError(msg)
        if self.gold and (self.decisions or self.effects or self.silver):
            msg = "a Gold scenario expects Gold records only"
            raise ValueError(msg)
        return self


class FlowScenario(ContractModel):
    """A scenario test (``scenarios/*.yaml``) of a flow version or an automation rule."""

    id: Slug
    flow_id: Slug | None = None
    automation_id: Slug | None = None
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    path: ScenarioPath
    sha256: Sha256Hex = Field(description="SHA-256 of the scenario file at this commit.")
    inputs: list[ScenarioInput] = Field(
        default_factory=list, max_length=50, description="Data flow scenarios."
    )
    decision_inputs: list[DecisionScenarioInput] = Field(
        default_factory=list, max_length=50, description="Decision flow scenarios."
    )
    lookups_ref: PayloadRef | None = Field(
        default=None,
        description="Decision flow scenarios: the synthetic lookups (inventory, graph, "
        "rule base, entitlements) the run answers from.",
    )
    parameters: dict[str, JsonValue] = Field(
        default_factory=dict,
        max_length=20,
        description="Decision flow scenarios: the parameters KNOTS passes the run from the "
        "configuration in force (AN-032: ``cti_rule`` of the ``detection`` domain's "
        "``cti.yaml``); empty: the notebook's own defaults.",
    )
    silver_inputs: list[SilverScenarioInput] = Field(
        default_factory=list,
        max_length=50,
        description="Silver notebook scenarios (NB-036): the sealed items it reads.",
    )
    gold_inputs: list[GoldScenarioInput] = Field(
        default_factory=list,
        max_length=50,
        description="Gold notebook scenarios (NB-042): the Silver records it reads.",
    )
    expect: ScenarioExpectation

    @model_validator(mode="after")
    def _subject(self) -> "FlowScenario":
        _one_subject(self.flow_id, self.automation_id)
        kinds = (self.inputs, self.decision_inputs, self.silver_inputs, self.gold_inputs)
        if sum(map(bool, kinds)) != 1:
            msg = "a scenario has either product events, decision inputs, Silver or Gold inputs"
            raise ValueError(msg)
        if bool(self.silver_inputs) != self.expect.silver or (
            self.silver_inputs and (self.automation_id is not None or self.lookups_ref)
        ):
            msg = "Silver inputs are for Silver notebooks and expect records or rejected items"
            raise ValueError(msg)
        if bool(self.gold_inputs) != self.expect.gold or (
            self.gold_inputs and (self.automation_id is not None or self.lookups_ref)
        ):
            msg = "Gold inputs are for Gold notebooks and expect Gold records"
            raise ValueError(msg)
        if self.decision_inputs and (self.automation_id is not None or self.expect.effects):
            msg = "decision inputs are for decision flows and expect decisions"
            raise ValueError(msg)
        if self.inputs and (self.expect.decisions or self.lookups_ref is not None):
            msg = "decisions and lookups are for decision inputs"
            raise ValueError(msg)
        if self.parameters and not self.decision_inputs:
            msg = "parameters are for decision inputs"
            raise ValueError(msg)
        subjects = {i.subject for i in self.decision_inputs}
        _unique([i.subject for i in self.decision_inputs], "decision subjects")
        if any(e.subject not in subjects for e in self.expect.decisions):
            msg = "an expected decision is about a subject of the scenario's input"
            raise ValueError(msg)
        return self

    @property
    def outcomes(self) -> frozenset[str]:
        return frozenset(e.outcome for e in self.expect.decisions)


class ScenarioEnvironment(StrEnum):
    TEST = "TEST"
    """A TEST tenant of the mock world, started from the API or after a deploy."""
    CI = "CI"
    """The ``flows:scenarios`` job on every merge to ``main``."""


class ScenarioRunStatus(StrEnum):
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    """At least one expectation did not hold."""
    ERROR = "error"
    """The run could not check its expectations (tenant, timeout, crash)."""


class ScenarioFailureReason(StrEnum):
    MISSING = "missing"
    """The expected effect did not happen."""
    UNEXPECTED = "unexpected"
    """An effect happened that the scenario rules out."""
    MISMATCH = "mismatch"
    """The effect happened with other values in ``fields``."""
    TIMEOUT = "timeout"


class ScenarioFailure(ContractModel):
    """One expectation that did not hold: its ID and field names, never values."""

    expectation_id: ExpectationId
    reason: ScenarioFailureReason
    fields: list[FieldName] = Field(default_factory=list, max_length=MAX_FIELDS)

    @model_validator(mode="after")
    def _fields(self) -> "ScenarioFailure":
        _unique(self.fields, "fields")
        if (self.reason is ScenarioFailureReason.MISMATCH) != bool(self.fields):
            msg = "a mismatch, and only a mismatch, names its fields"
            raise ValueError(msg)
        return self


class ScenarioRun(ContractModel):
    id: Uuid
    flow_id: Slug | None = None
    automation_id: Slug | None = None
    version: int | None = Field(default=None, ge=1, description="Flows only.")
    commit_sha: CommitSha = Field(description="The commit the scenario and the flow came from.")
    scenario_id: Slug
    scenario_sha256: Sha256Hex
    environment: ScenarioEnvironment
    status: ScenarioRunStatus
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    started_by: UserId | None = Field(default=None, description="Absent for CI and KNOTS.")
    failures: list[ScenarioFailure] = Field(default_factory=list, max_length=MAX_FAILURES)
    error_summary: str | None = Field(
        default=None, max_length=MAX_SUMMARY, description="Error classes only, never values."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "ScenarioRun":
        subject = _one_subject(self.flow_id, self.automation_id)
        if (subject is ContentSubject.FLOW) != (self.version is not None):
            msg = "a flow scenario run names the version, an automation run does not"
            raise ValueError(msg)
        _finished(self.ended_at, self.started_at, self.status is not ScenarioRunStatus.RUNNING)
        if (self.status is ScenarioRunStatus.FAILED) != bool(self.failures):
            msg = "a failed run, and only a failed run, lists failures"
            raise ValueError(msg)
        if (self.status is ScenarioRunStatus.ERROR) != (self.error_summary is not None):
            msg = "an error run, and only an error run, has an error summary"
            raise ValueError(msg)
        return self


class ScenarioRunCreate(ContractModel):
    """Start scenario runs on TEST. The commit is named again, so a stale view runs nothing."""

    commit_sha: CommitSha
    scenario_ids: list[Slug] = Field(
        default_factory=list, max_length=MAX_EXPECTATIONS, description="Empty: all of them."
    )

    @model_validator(mode="after")
    def _ids(self) -> "ScenarioRunCreate":
        _unique(self.scenario_ids, "scenario_ids")
        return self


class ScenarioRunQuery(ContractModel):
    environment: ScenarioEnvironment | None = None
    status: ScenarioRunStatus | None = None
    commit_sha: CommitSha | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class ShadowRunStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ShadowFieldChange(ContractModel):
    """How many changed records differ in one field: the name, never the values."""

    field: FieldName
    count: int = Field(ge=1)


class RecordedWindow(ContractModel):
    """A window of recorded Bronze batches (ADR 0019 section 3.7): ``from`` inclusive,
    ``to`` exclusive, both by the time KNOTS received the items."""

    from_: AwareDatetime = Field(alias="from")
    to: AwareDatetime

    @model_validator(mode="after")
    def _ordered(self) -> "RecordedWindow":
        if self.to <= self.from_:
            msg = "a window ends after it starts"
            raise ValueError(msg)
        return self

    @property
    def length(self) -> timedelta:
        return self.to - self.from_


class ShadowRun(ContractModel):
    """The candidate version on PROD batches next to the PROD version, without effects.

    ``same`` + ``changed`` + ``new`` + ``missing`` records: ``new`` only the candidate
    emitted, ``missing`` only PROD emitted. The candidate's output is dropped after the
    comparison. A **recorded** run (LAYERS L8) takes its batches from Bronze in
    ``windowFrom`` to ``windowTo`` instead of the next live polls, and runs the PROD
    version on the same batches as the reference (LG9)."""

    id: Uuid
    flow_id: Slug
    candidate_version: int = Field(ge=1)
    candidate_commit_sha: CommitSha
    prod_version: int = Field(ge=1)
    status: ShadowRunStatus
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    started_by: UserId | None = Field(default=None, description="Absent when KNOTS started it.")
    batches_planned: int = Field(ge=1, le=50)
    batches: int = Field(ge=0, le=50, description="PROD batches compared so far.")
    same: int = Field(default=0, ge=0)
    changed: int = Field(default=0, ge=0)
    new: int = Field(default=0, ge=0)
    missing: int = Field(default=0, ge=0)
    changed_fields: list[ShadowFieldChange] = Field(default_factory=list, max_length=100)
    error_summary: str | None = Field(default=None, max_length=MAX_SUMMARY)
    recorded: bool = Field(
        default=False, description="Batches from Bronze, not live polls (LAYERS L8)."
    )
    window_from: AwareDatetime | None = Field(
        default=None, description="Recorded runs only: the window's start (inclusive)."
    )
    window_to: AwareDatetime | None = Field(
        default=None, description="Recorded runs only: the window's end (exclusive)."
    )

    @property
    def records(self) -> int:
        return self.same + self.changed + self.new + self.missing

    def _recorded_window(self) -> None:
        if self.recorded != (self.window_from is not None) or self.recorded != (
            self.window_to is not None
        ):
            msg = "a recorded run, and only a recorded run, names its window"
            raise ValueError(msg)
        if self.window_from is None or self.window_to is None:
            return
        if self.window_to <= self.window_from:
            msg = "a window ends after it starts"
            raise ValueError(msg)
        if self.window_to > self.started_at or self.window_from < self.started_at - timedelta(
            days=MAX_RECORDED_DAYS
        ):
            msg = "a recorded window lies within the 7 days before the run started"
            raise ValueError(msg)

    @model_validator(mode="after")
    def _consistent(self) -> "ShadowRun":
        if self.candidate_version == self.prod_version:
            msg = "a shadow run compares another version with PROD"
            raise ValueError(msg)
        if self.batches > self.batches_planned:
            msg = "more batches compared than planned"
            raise ValueError(msg)
        _finished(self.ended_at, self.started_at, self.status is not ShadowRunStatus.RUNNING)
        if self.status is ShadowRunStatus.COMPLETED and self.batches == 0:
            msg = "a completed shadow run compared at least one batch"
            raise ValueError(msg)
        if (self.status is ShadowRunStatus.FAILED) != (self.error_summary is not None):
            msg = "a failed run, and only a failed run, has an error summary"
            raise ValueError(msg)
        _unique([c.field for c in self.changed_fields], "changed fields")
        if (self.changed == 0) != (not self.changed_fields):
            msg = "changed records name the changed fields, and only they"
            raise ValueError(msg)
        if any(c.count > self.changed for c in self.changed_fields):
            msg = "a field changed in more records than changed"
            raise ValueError(msg)
        self._recorded_window()
        return self


class ShadowRunCreate(ContractModel):
    commit_sha: CommitSha = Field(description="The candidate's commit, named again.")
    batches: int = Field(default=DEFAULT_SHADOW_BATCHES, ge=1, le=MAX_SHADOW_BATCHES)
    recorded: RecordedWindow | None = Field(
        default=None,
        description="Replay Bronze batches of this window instead of waiting for live polls "
        "(LAYERS L8): at most 7 days long, and the API refuses a window that starts more than "
        "7 days ago or lies in the future. At most ``batches`` batches are read.",
    )

    @model_validator(mode="after")
    def _window(self) -> "ShadowRunCreate":
        if self.recorded is not None and self.recorded.length > timedelta(days=MAX_RECORDED_DAYS):
            msg = "a recorded window is at most 7 days long"
            raise ValueError(msg)
        return self


class ShadowRunQuery(ContractModel):
    status: ShadowRunStatus | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class CanaryTrigger(StrEnum):
    SCHEDULE = "schedule"
    """Every 15 minutes."""
    PROMOTION = "promotion"
    """Right after a version was promoted to PROD."""
    ROLLBACK = "rollback"
    """Right after PROD was rolled back to the previous version."""


class CanaryRunStatus(StrEnum):
    RUNNING = "running"
    PASSED = "passed"
    FAILED = "failed"
    """A step failed: the path through PROD is broken."""
    ERROR = "error"
    """The canary itself could not run (the mock world is down, ...)."""


class CanaryStepName(StrEnum):
    """The end-to-end path a canary checks, in order."""

    EVENT_INJECTED = "event_injected"
    DECISION_RECORDED = "decision_recorded"
    """Decision flows (SIMPLE S3): the canary's decision request was decided by the PROD
    version, as expected, not by the KNOTS default. Skipped for source canaries."""
    SIGNAL_STORED = "signal_stored"
    BRONZE_RECORDED = "bronze_recorded"
    """The injected item is in Bronze with the hash of what the intake read; a scheduled
    canary also checks that an earlier canary's hour was sealed (LY-011). Skipped while
    Bronze is off and for sources Bronze never records (``portal``)."""
    BRONZE_SEALED = "bronze_sealed"
    """Bronze on notebooks (ND3, NB-024): every injected item was sealed by the broker
    (step ``intake``) with the hash of what the canary injected, and the intake recorded
    its outcome. Skipped while the source is not read through a PROD intake notebook."""
    SILVER_RECORDED = "silver_recorded"
    """Silver record and Gold notebooks (NB-037): the canary's registered items became the
    expected ``silver.<dataset>`` records of the PROD Silver version, stored as canary
    records only (``canary_records``, never ``silver_records``). Skipped for other
    canaries."""
    GOLD_RECORDED = "gold_recorded"
    """Gold notebooks (NB-037): the canary's Silver records became the expected
    ``gold.<capability>.<dataset>`` records of the PROD Gold version, stored as canary
    records only (never ``gold_records``). Skipped for other canaries."""
    WORK_ITEM_CORRELATED = "work_item_correlated"
    """A work item tagged ``testing`` in ``knots-canary``, never an analyst queue."""
    CONTEXT_SECTIONS = "context_sections"
    AUTOMATION_DRY_RUN = "automation_dry_run"
    """The automation ran as a dry run; no real action started."""
    BRONZE_SHIPPED = "bronze_shipped"
    """While an external layer backend is active, the injected items were shipped within
    the ship interval plus 2 minutes (LY-031). A failure marks the backend degraded, never
    a flow. Skipped without an external backend."""
    CLOSED = "closed"


class CanaryStepStatus(StrEnum):
    PENDING = "pending"
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class CanaryStep(ContractModel):
    name: CanaryStepName
    status: CanaryStepStatus
    duration_ms: int | None = Field(default=None, ge=0)
    message: str | None = Field(
        default=None, max_length=300, description="Step and field names, counts; no values."
    )


class CanaryRun(ContractModel):
    """One end-to-end check in PROD, in the canary namespace. Every run is audited."""

    id: Uuid
    flow_id: Slug | None = None
    automation_id: Slug | None = None
    version: int | None = Field(default=None, ge=1, description="Flows: the PROD version.")
    trigger: CanaryTrigger
    status: CanaryRunStatus
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    steps: list[CanaryStep] = Field(min_length=1, max_length=len(CanaryStepName))
    ticket_id: TicketId | None = Field(
        default=None, description="The canary work item, tagged ``testing``."
    )
    error_summary: str | None = Field(default=None, max_length=MAX_SUMMARY)

    @model_validator(mode="after")
    def _consistent(self) -> "CanaryRun":
        subject = _one_subject(self.flow_id, self.automation_id)
        if (subject is ContentSubject.FLOW) != (self.version is not None):
            msg = "a flow canary names the PROD version, an automation canary does not"
            raise ValueError(msg)
        order = list(CanaryStepName)
        names = [s.name for s in self.steps]
        _unique([n.value for n in names], "steps")
        if names != sorted(names, key=order.index):
            msg = "steps are in the order of the path"
            raise ValueError(msg)
        _finished(self.ended_at, self.started_at, self.status is not CanaryRunStatus.RUNNING)
        statuses = {s.status for s in self.steps}
        failed = CanaryStepStatus.FAILED in statuses
        if (self.status is CanaryRunStatus.FAILED) != failed:
            msg = "a canary failed exactly when one of its steps failed"
            raise ValueError(msg)
        if self.status is CanaryRunStatus.PASSED and not statuses <= {
            CanaryStepStatus.PASSED,
            CanaryStepStatus.SKIPPED,
        }:
            msg = "a passed canary has only passed or skipped steps"
            raise ValueError(msg)
        if (self.status is CanaryRunStatus.ERROR) != (self.error_summary is not None):
            msg = "an error run, and only an error run, has an error summary"
            raise ValueError(msg)
        return self


class CanaryRunQuery(ContractModel):
    flow_id: Slug | None = None
    automation_id: Slug | None = None
    status: CanaryRunStatus | None = None
    trigger: CanaryTrigger | None = None
    cursor: str | None = Field(default=None, max_length=512)
    limit: int = Field(default=50, ge=1, le=200)


class CanaryHealthStatus(StrEnum):
    PASSING = "passing"
    FAILING = "failing"
    UNKNOWN = "unknown"
    """No finished canary run yet, or the last one could not run."""


class CanaryHealth(ContractModel):
    """Canary health of one flow or automation rule on the admin home."""

    subject: ContentSubject
    flow_id: Slug | None = None
    automation_id: Slug | None = None
    name: str = Field(min_length=1, max_length=200)
    version: int | None = Field(default=None, ge=1, description="Flows: the PROD version.")
    status: CanaryHealthStatus
    last_run_id: Uuid | None = None
    last_run_at: AwareDatetime | None = None
    last_failure_at: AwareDatetime | None = None
    last_failed_step: CanaryStepName | None = None
    consecutive_failures: int = Field(default=0, ge=0)
    degraded: bool = Field(default=False, description="Flows: the PROD version is degraded.")
    rollback_version: int | None = Field(
        default=None, ge=1, description="Flows: where ``rollbackFlow`` would return to."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "CanaryHealth":
        if _one_subject(self.flow_id, self.automation_id) is not self.subject:
            msg = "subject matches the ID given"
            raise ValueError(msg)
        if self.subject is ContentSubject.AUTOMATION and (
            self.version is not None or self.degraded or self.rollback_version is not None
        ):
            msg = "versions, degradation and rollback are for flows"
            raise ValueError(msg)
        if (self.status is CanaryHealthStatus.FAILING) != (self.consecutive_failures > 0):
            msg = "failing exactly when the last runs failed"
            raise ValueError(msg)
        if (self.last_run_id is None) != (self.last_run_at is None):
            msg = "last_run_id and last_run_at are set together"
            raise ValueError(msg)
        if self.rollback_version is not None and not self.degraded:
            msg = "a rollback is offered only for a degraded version"
            raise ValueError(msg)
        return self


class CanaryOverview(ContractModel):
    generated_at: AwareDatetime
    interval_minutes: int = Field(default=CANARY_INTERVAL_MINUTES, ge=1)
    items: list[CanaryHealth] = Field(default_factory=list, max_length=500)


class PromotionCheckName(StrEnum):
    """Every check of the promotion gate, in the order the promote page shows them."""

    UNIT_TEST = "unit_test"
    """A passing test report at 100 % line coverage."""
    TEST_RUN = "test_run"
    """The version is in TEST with the hashes the promoter reviewed, and its last TEST
    pipeline run succeeded without a rejected record."""
    SCENARIOS = "scenarios"
    """Every scenario of the version passed on TEST for its commit (L8)."""
    SHADOW = "shadow"
    """Shadow runs of at least N batches against PROD, reviewed by the promoter (L8)."""
    LINT = "lint"
    """No blocking lint finding of the version's content without an approved, unexpired
    waiver (AN-071); warnings never block."""
    FOUR_EYES = "four_eyes"
    """The caller is a platform admin other than the author, contributors and deployer."""


class PromotionRefusal(StrEnum):
    """Why a check failed. The same values as ``vibesoar_policy.Reason``."""

    TEST_INSUFFICIENT = "test_insufficient"
    TEST_RUN_MISSING = "test_run_missing"
    NOT_IN_TEST = "not_in_test"
    HASH_MISMATCH = "hash_mismatch"
    SCENARIOS_MISSING = "scenarios_missing"
    SCENARIOS_FAILED = "scenarios_failed"
    SHADOW_INSUFFICIENT = "shadow_insufficient"
    SHADOW_NOT_REVIEWED = "shadow_not_reviewed"
    OWN_COMMIT = "own_commit"
    OWN_DEPLOYMENT = "own_deployment"
    AUTHOR_NOT_ADMIN = "author_not_admin"
    NO_RULE = "no_rule"
    WRONG_RESOURCE = "wrong_resource"
    LINT_BLOCKING = "lint_blocking"
    """A blocking lint finding has no approved, unexpired waiver (AN-071)."""
    LINT_UNAVAILABLE = "lint_unavailable"
    """The content could not be read: refused (fail closed)."""
    LINT_CONFIG_UNAVAILABLE = "lint_config_unavailable"
    """The bank's own lint rules (the ``lint`` domain, AN-074) cannot load: every promotion
    is refused (fail closed)."""
    OWN_WAIVER_REQUEST = "own_waiver_request"
    """The promoter requested a waiver the lint check would pass on (NFR-05)."""


class PromotionCheck(ContractModel):
    name: PromotionCheckName
    passed: bool
    refusal: PromotionRefusal | None = None
    waived: bool = Field(
        default=False,
        description="Shadow only: the flow has no version in PROD to compare with yet.",
    )
    scenario_ids_passed: list[Slug] = Field(default_factory=list, max_length=200)
    scenario_ids_failed: list[Slug] = Field(
        default_factory=list, max_length=200, description="Last run on TEST failed or errored."
    )
    scenario_ids_missing: list[Slug] = Field(
        default_factory=list, max_length=200, description="No run on TEST for this commit."
    )
    shadow_batches: int | None = Field(
        default=None, ge=0, description="Reviewed batches of completed shadow runs."
    )
    shadow_batches_required: int | None = Field(default=None, ge=1)
    shadow_run_ids: list[Uuid] = Field(default_factory=list, max_length=50)
    recorded_shadow_run_ids: list[Uuid] = Field(
        default_factory=list,
        max_length=50,
        description="The counted shadow runs whose batches came from Bronze (LAYERS L8), "
        "shown as recorded; a subset of ``shadowRunIds``.",
    )
    lint: LintCheckEvidence | None = Field(
        default=None, description="Lint only: the findings it counted (AN-071)."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "PromotionCheck":
        if self.lint is not None and self.name is not PromotionCheckName.LINT:
            msg = "lint evidence belongs to the lint check"
            raise ValueError(msg)
        if not set(self.recorded_shadow_run_ids) <= set(self.shadow_run_ids):
            msg = "recorded shadow runs are among the counted shadow runs"
            raise ValueError(msg)
        if self.passed == (self.refusal is not None):
            msg = "a failed check, and only a failed check, names its refusal"
            raise ValueError(msg)
        if self.waived and (self.name is not PromotionCheckName.SHADOW or not self.passed):
            msg = "only a passed shadow check is waived"
            raise ValueError(msg)
        scenario_detail = (
            self.scenario_ids_passed or self.scenario_ids_failed or self.scenario_ids_missing
        )
        if scenario_detail and self.name is not PromotionCheckName.SCENARIOS:
            msg = "scenario IDs belong to the scenarios check"
            raise ValueError(msg)
        shadow_detail = (
            self.shadow_batches is not None
            or self.shadow_batches_required is not None
            or self.shadow_run_ids
        )
        if shadow_detail and self.name is not PromotionCheckName.SHADOW:
            msg = "shadow evidence belongs to the shadow check"
            raise ValueError(msg)
        return self


class PromotionGate(ContractModel):
    """The promotion checklist of one version for the caller: each check with its evidence.
    ``promoteFlowVersionToProd`` answers 409 ``conflict`` with ``details.gate`` when
    ``allowed`` is false."""

    flow_id: Slug
    version: int = Field(ge=1)
    commit_sha: CommitSha
    allowed: bool
    checks: list[PromotionCheck] = Field(min_length=len(PromotionCheckName))
    shadow_batches_required: int = Field(default=DEFAULT_SHADOW_BATCHES, ge=1)
    evaluated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> "PromotionGate":
        if [c.name for c in self.checks] != list(PromotionCheckName):
            msg = "every check exactly once, in order"
            raise ValueError(msg)
        if self.allowed != all(c.passed for c in self.checks):
            msg = "allowed exactly when every check passed"
            raise ValueError(msg)
        return self
