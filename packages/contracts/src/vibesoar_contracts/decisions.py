"""Decisions of the KNOTS Simple capabilities (SIMPLE S2 to S6, ADR 0016).

Every capability ships a simple version ("KNOTS Simple UEBA", "KNOTS Simple Firewall
Rule Management", ...). Its **decision logic** lives in a decision flow: a notebook in
git with a test, scenarios, shadow runs, four-eyes promotion and canaries, like every
flow (ADR 0011, ADR 0015). The **plumbing** stays in KNOTS: the data model, the UI, the
workflow, the actions, the audit trail and the policy.

- A :class:`~vibesoar_contracts.flows.DecisionPoint` is one decision a capability
  delegates (``ueba_user_risk``, ``firewall_change_risk``, ...). Its spec
  (:data:`DECISION_POINTS`) fixes the capability, the stage, the record a flow emits,
  the subjects it decides about, the verdicts it may give and what happens without a
  flow (:class:`FallbackMode`).
- KNOTS builds the **input batch** from its own data (:class:`DecisionInput`: the
  subject and its context). The flow sees nothing else, apart from bounded, read-only
  lookups.
- The flow emits **typed records**: :class:`ScoreRecord`, :class:`AssessmentRecord`,
  :class:`VerdictRecord`, :class:`DetectionRecord`. The worker validates each strictly
  (failures name schema fields, never values) and stores the result as a
  :class:`Decision` with the :class:`DecisionRef` (flow, version, commit) that produced
  it, so every score and assessment is explainable and auditable (S6).
- **No free text** from a flow reaches the UI through findings or factors: a finding is
  a ``kind`` and a ``messageKey`` from the capability's catalog plus a few typed
  ``fields``; the UI renders the key through the i18n catalog (NFR-14) as plain text.
  Detection titles are the exception: they become signal titles, plain text, as the
  titles of source flows already are.
- **Fail closed** (S4): without a promoted flow, or when a run fails, KNOTS decides with
  the capability's Python default where one exists (``fallback``, "assessed by the
  KNOTS default"); where a default would be unsafe the assessment is ``unknown`` with
  risk ``high``.
- **Asynchronous** (S5): a decision is ``pending`` until the worker has decided it.
"""

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Final, Literal

from pydantic import (
    AwareDatetime,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StringConstraints,
    field_validator,
    model_validator,
)

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.flows import (
    DECISION_POINT_STAGES,
    CommitSha,
    DecisionPoint,
    FlowStage,
)
from vibesoar_contracts.ids import EntityId, FieldName, Slug, Uuid
from vibesoar_contracts.signals import SignalSeverity

MAX_FINDINGS: Final = 50
MAX_FACTORS: Final = 20
MAX_FIELDS: Final = 10
MAX_DETECTIONS_PER_ITEM: Final = 20
MAX_CONTEXT_BYTES: Final = 64 * 1024
"""Largest context KNOTS puts into one decision input."""
MAX_INPUT_REFS: Final = 64
"""Input references a decision records at most (ADR 0019 section 4)."""
SCORE_TOLERANCE: Final = 1.0
"""The factors' points add up to the score within this (rounding)."""
SCORE_BUCKET_WIDTH: Final = 10
"""Shadow runs compare scores by bucket (0-9, 10-19, ..., 90-100), never exactly."""

AUDIT_DECISION_RECORDED: Final = "decision.recorded"
"""Outbox event of every finished decision (one audit record): ids, statuses and the
producing flow version, never inputs or record values."""


class DecisionRecordKind(StrEnum):
    """What a decision flow emits; one per stage."""

    DETECTION = "detection"
    SCORE = "score"
    ASSESSMENT = "assessment"
    VERDICT = "verdict"


STAGE_RECORDS: Final = {
    FlowStage.DETECT: DecisionRecordKind.DETECTION,
    FlowStage.SCORE: DecisionRecordKind.SCORE,
    FlowStage.ASSESS: DecisionRecordKind.ASSESSMENT,
    FlowStage.TRIAGE: DecisionRecordKind.VERDICT,
}


class Verdict(StrEnum):
    """Every verdict a decision may give; each point allows a subset."""

    ACCEPTABLE = "acceptable"
    """No concern found."""
    REVIEW = "review"
    """A person should look closer before it goes ahead."""
    REJECT = "reject"
    """It should not go ahead (for example an SoD conflict)."""
    UNKNOWN = "unknown"
    """It cannot be judged (input missing, fail closed)."""
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    SELECTED = "selected"
    """Selected, for example a rule due for recertification."""
    NOT_SELECTED = "not_selected"
    LIKELY_VICTIM = "likely_victim"
    """UEBA: low score, the user's own device was hit, no behavioural factor."""
    LOW_RISK = "low_risk"


class DecisionSubjectKind(StrEnum):
    """What a decision is about: an entity of the graph, a work item or a signal."""

    USER = "user"
    DEVICE = "device"
    FIREWALL_RULE = "firewall_rule"
    MAIL = "mail"
    TICKET = "ticket"
    SIGNAL = "signal"


SubjectRef = Annotated[
    str,
    StringConstraints(
        pattern=r"^(user|device|firewall_rule|mail|ticket|signal):[^\s/]{1,250}$",
    ),
]
"""``<kind>:<id>``, for example ``user:jmeier``, ``ticket:FW-CHG-48250`` or
``signal:<uuid>``: the subject kind and id of a decision in one reference."""

CatalogKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
"""A finding kind or a factor name: a key of the capability's catalog."""
MessageKey = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{1,40}(\.[a-z0-9_]{1,40}){1,3}$")
]
"""An i18n key of the capability's catalog, for example ``firewall.overlap.wider``."""
RuleId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,99}$")]
InputRef = Annotated[
    str, StringConstraints(max_length=260, pattern=r"^[a-z][a-z_]{1,31}:[^\s]{1,250}$")
]
"""What a decision read, as an id only (ADR 0019 section 4, lineage): ``<kind>:<key>``,
for example ``signal:<uuid>``, ``user:jdoe``, ``ticket:SEC-INC-48213`` or
``connector:defender-xdr@2``. Never a value."""
Technique = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
FieldText = Annotated[str, StringConstraints(max_length=200, pattern=r"^[^\x00-\x1f\x7f<>]*$")]
"""A short text field of a finding: no control characters, no angle brackets; shown as
plain text, never as markup."""
FieldValue = StrictBool | StrictInt | StrictFloat | FieldText
"""What a finding or factor may carry to fill its message: a flag, a number or a short
text (an entity id, a rule number, a port)."""

_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def subject_kind(ref: str) -> DecisionSubjectKind:
    """The kind of a :data:`SubjectRef`."""
    return DecisionSubjectKind(ref.split(":", 1)[0])


def score_bucket(score: int) -> int:
    """The bucket a shadow run compares: ``0``, ``10``, ..., ``90`` (100 counts as 90)."""
    return min(max(score, 0), 99) // SCORE_BUCKET_WIDTH * SCORE_BUCKET_WIDTH


def _fields(values: dict[str, FieldValue]) -> dict[str, FieldValue]:
    for value in values.values():
        if isinstance(value, float) and not math.isfinite(value):
            msg = "field values are finite numbers"
            raise ValueError(msg)
    return values


def _unique(values: list[str], what: str) -> None:
    if len(set(values)) != len(values):
        msg = f"{what} must be unique"
        raise ValueError(msg)


class Finding(ContractModel):
    """One finding of an assessment or verdict: a catalog kind and message, never free
    text. ``fields`` fill the message's placeholders."""

    kind: CatalogKey
    severity: RiskClass
    message_key: MessageKey
    fields: dict[FieldName, FieldValue] = Field(default_factory=dict, max_length=MAX_FIELDS)

    @field_validator("fields")
    @classmethod
    def _finite(cls, value: dict[str, FieldValue]) -> dict[str, FieldValue]:
        return _fields(value)


class ScoreFactor(ContractModel):
    """One factor of a score: how much it may add (``weight``), what was observed
    (``value``) and what it added (``points``)."""

    name: CatalogKey
    weight: float = Field(ge=0, le=100, allow_inf_nan=False)
    value: float = Field(ge=-1e9, le=1e9, allow_inf_nan=False)
    points: float = Field(ge=0, le=100, allow_inf_nan=False)
    message_key: MessageKey | None = None
    fields: dict[FieldName, FieldValue] = Field(default_factory=dict, max_length=MAX_FIELDS)
    need_to_know: Slug | None = Field(
        default=None,
        description="A restricted factor (e.g. ``hr``): shown only with that need to know.",
    )

    @field_validator("fields")
    @classmethod
    def _finite(cls, value: dict[str, FieldValue]) -> dict[str, FieldValue]:
        return _fields(value)

    @model_validator(mode="after")
    def _capped(self) -> "ScoreFactor":
        if self.points > self.weight:
            msg = "a factor adds at most its weight"
            raise ValueError(msg)
        return self


class ScoreRecord(ContractModel):
    """``score`` stage: a score from 0 to 100, explained by its factors (S6)."""

    subject: SubjectRef
    score: int = Field(ge=0, le=100)
    factors: list[ScoreFactor] = Field(min_length=1, max_length=MAX_FACTORS)
    verdict: Verdict | None = None

    @model_validator(mode="after")
    def _explained(self) -> "ScoreRecord":
        _unique([f.name for f in self.factors], "factor names")
        if abs(sum(f.points for f in self.factors) - self.score) > SCORE_TOLERANCE:
            msg = "the factors' points add up to the score"
            raise ValueError(msg)
        return self


class AssessmentRecord(ContractModel):
    """``assess`` stage: a verdict with a risk class and findings on a proposal (a
    firewall change, an access request, a vulnerability's priority)."""

    subject: SubjectRef
    verdict: Verdict
    risk_class: RiskClass
    findings: list[Finding] = Field(default_factory=list, max_length=MAX_FINDINGS)

    @property
    def subject_kind(self) -> DecisionSubjectKind:
        return subject_kind(self.subject)


class VerdictRecord(ContractModel):
    """``triage`` stage: a verdict with findings on a reported item (a reported mail)."""

    subject: SubjectRef
    verdict: Verdict
    findings: list[Finding] = Field(default_factory=list, max_length=MAX_FINDINGS)


class DetectionRecord(ContractModel):
    """``detect`` stage: one rule that fired on an input item (a signal). The platform
    turns detections into signals; the title is plain text."""

    rule_id: RuleId
    subject: SubjectRef = Field(description="The input item the rule fired on.")
    severity: SignalSeverity
    title: str = Field(min_length=1, max_length=200)
    entity_refs: list[EntityId] = Field(default_factory=list, max_length=50)
    techniques: list[Technique] = Field(default_factory=list, max_length=20)

    @field_validator("title", mode="before")
    @classmethod
    def _plain(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        return " ".join(_CONTROL.sub(" ", value).replace("<", " ").replace(">", " ").split())


RECORD_MODELS: Final[
    dict[
        DecisionRecordKind,
        type[ScoreRecord] | type[AssessmentRecord] | type[VerdictRecord] | type[DetectionRecord],
    ]
] = {
    DecisionRecordKind.SCORE: ScoreRecord,
    DecisionRecordKind.ASSESSMENT: AssessmentRecord,
    DecisionRecordKind.VERDICT: VerdictRecord,
    DecisionRecordKind.DETECTION: DetectionRecord,
}
DecisionRecord = ScoreRecord | AssessmentRecord | VerdictRecord | DetectionRecord


class FallbackMode(StrEnum):
    """What KNOTS records without a promoted flow, or when its run fails (S4)."""

    KNOTS_DEFAULT = "knots_default"
    """The capability's built-in Python default decides ("assessed by the KNOTS
    default"); without one registered, as ``fail_closed`` or ``none``."""
    FAIL_CLOSED = "fail_closed"
    """No safe default: the assessment is ``unknown`` with risk ``high``."""
    NONE = "none"
    """Nothing decides: the decision is ``failed`` (a score or detections are missing)."""


@dataclass(frozen=True)
class DecisionPointSpec:
    point: DecisionPoint
    capability: Capability
    stage: FlowStage
    subjects: frozenset[DecisionSubjectKind]
    verdicts: frozenset[Verdict]
    fallback: FallbackMode
    simple_name: str
    """The English product name (S1); the UI shows ``capability.simple.<capability>``."""

    @property
    def record(self) -> DecisionRecordKind:
        return STAGE_RECORDS[self.stage]


SIMPLE_NAMES: Final[dict[Capability, str]] = {
    Capability.DETECTION: "KNOTS Simple Detection",
    Capability.ORCHESTRATION: "KNOTS Simple Orchestration",
    Capability.FIREWALL_POLICY: "KNOTS Simple Firewall Rule Management",
    Capability.IDENTITY: "KNOTS Simple Identity Governance",
    Capability.UEBA: "KNOTS Simple UEBA",
    Capability.SANDBOX: "KNOTS Simple Sandbox",
    Capability.TICKETING: "KNOTS",
}
"""What the step provider ``builtin`` is called per capability (S1). Tracking is always
KNOTS. Where a connector does the step, the UI names the product instead."""

_ASSESS = frozenset({Verdict.ACCEPTABLE, Verdict.REVIEW, Verdict.REJECT, Verdict.UNKNOWN})
_SELECT = frozenset({Verdict.SELECTED, Verdict.NOT_SELECTED, Verdict.UNKNOWN})
_U = DecisionSubjectKind


def _spec(
    point: DecisionPoint,
    subjects: frozenset[DecisionSubjectKind],
    verdicts: frozenset[Verdict],
    fallback: FallbackMode,
    simple_name: str,
) -> DecisionPointSpec:
    capability, stage = DECISION_POINT_STAGES[point]
    return DecisionPointSpec(point, capability, stage, subjects, verdicts, fallback, simple_name)


DECISION_POINTS: Final[dict[DecisionPoint, DecisionPointSpec]] = {
    s.point: s
    for s in (
        _spec(
            DecisionPoint.UEBA_USER_RISK,
            frozenset({_U.USER}),
            frozenset({Verdict.LIKELY_VICTIM, Verdict.LOW_RISK, Verdict.REVIEW}),
            FallbackMode.KNOTS_DEFAULT,
            "KNOTS Simple UEBA",
        ),
        _spec(
            DecisionPoint.FIREWALL_CHANGE_RISK,
            frozenset({_U.TICKET}),
            _ASSESS,
            FallbackMode.FAIL_CLOSED,
            "KNOTS Simple Firewall Rule Management",
        ),
        _spec(
            DecisionPoint.FIREWALL_RECERTIFICATION,
            frozenset({_U.FIREWALL_RULE}),
            _SELECT,
            FallbackMode.KNOTS_DEFAULT,
            "KNOTS Simple Firewall Rule Management",
        ),
        _spec(
            DecisionPoint.IDENTITY_SOD,
            frozenset({_U.TICKET}),
            _ASSESS,
            FallbackMode.FAIL_CLOSED,
            "KNOTS Simple Identity Governance",
        ),
        _spec(
            DecisionPoint.IDENTITY_JML,
            frozenset({_U.TICKET}),
            frozenset({Verdict.REVIEW, Verdict.UNKNOWN}),
            FallbackMode.FAIL_CLOSED,
            "KNOTS Simple Identity Governance",
        ),
        _spec(
            DecisionPoint.DETECTION_RULES,
            frozenset({_U.SIGNAL}),
            frozenset(),
            FallbackMode.KNOTS_DEFAULT,
            "KNOTS Simple Detection",
        ),
        _spec(
            DecisionPoint.PHISHING_TRIAGE,
            frozenset({_U.SIGNAL, _U.TICKET, _U.MAIL}),
            frozenset({Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.CLEAN, Verdict.UNKNOWN}),
            FallbackMode.FAIL_CLOSED,
            "KNOTS Simple Phishing Triage",
        ),
        _spec(
            DecisionPoint.VULNERABILITY_PRIORITY,
            frozenset({_U.TICKET}),
            frozenset({Verdict.ACCEPTABLE, Verdict.REVIEW, Verdict.UNKNOWN}),
            FallbackMode.KNOTS_DEFAULT,
            "KNOTS Simple Vulnerability Prioritisation",
        ),
        _spec(
            DecisionPoint.SAMPLE_SCORE,
            frozenset({_U.USER}),
            frozenset({Verdict.LOW_RISK, Verdict.REVIEW}),
            FallbackMode.KNOTS_DEFAULT,
            "KNOTS Simple sample score",
        ),
    )
}
"""Every decision point (``DecisionPoint``) with its fixed shape."""


def points_of(capability: Capability) -> tuple[DecisionPoint, ...]:
    """The decision points of a capability, in declaration order."""
    return tuple(p for p, s in DECISION_POINTS.items() if s.capability is capability)


def capability_stages(capability: Capability) -> frozenset[FlowStage]:
    """The decision flow stages of a capability (``Capability`` -> its stages)."""
    return frozenset(DECISION_POINTS[p].stage for p in points_of(capability))


class DecisionInput(ContractModel):
    """One item of a decision flow's batch, built by KNOTS from its own data. The flow
    decides about ``subject`` and nothing else; ``context`` is what the capability chose
    to give it (for a firewall change: the proposed rule; for a user: the activity)."""

    id: Uuid = Field(description="The decision id.")
    kind: Literal["decision"] = "decision"
    point: DecisionPoint
    subject: SubjectRef
    context: dict[str, JsonValue] = Field(default_factory=dict)
    requested_at: AwareDatetime


class DecisionRef(ContractModel):
    """The flow version that produced a decision (S6): "flow simple-ueba v3"."""

    flow_id: Slug
    version: int = Field(ge=1)
    commit_sha: CommitSha


class DecisionStatus(StrEnum):
    PENDING = "pending"
    """Requested; the worker has not decided yet (S5: "Assessment pending")."""
    DECIDED = "decided"
    """Decided by the promoted decision flow (``decidedBy``)."""
    FALLBACK = "fallback"
    """Decided by the KNOTS default, or fail closed (``fallbackReason`` says why)."""
    FAILED = "failed"
    """Nothing could decide (no flow result and no safe default)."""


class FallbackReason(StrEnum):
    NO_FLOW = "no_flow"
    """No enabled decision flow with a version in PROD for the point."""
    AMBIGUOUS_FLOWS = "ambiguous_flows"
    """Two enabled PROD flows for one point (the API refuses that, LR-3): neither runs."""
    RUN_FAILED = "run_failed"
    """The run failed as a whole, after its retries (sandbox, timeout, an exception)."""
    NO_RECORD = "no_record"
    """The flow emitted nothing for the subject (and did not skip it)."""
    RECORD_REJECTED = "record_rejected"
    """The flow's record broke the schema, the point's verdicts or its catalog."""
    SKIPPED = "skipped"
    """The flow declined the item (``knots.skip``)."""


class Decision(ContractModel):
    """One decision about one subject, as the capability stores and shows it."""

    id: Uuid
    point: DecisionPoint
    capability: Capability
    stage: FlowStage
    subject: SubjectRef
    status: DecisionStatus
    requested_at: AwareDatetime
    decided_at: AwareDatetime | None = None
    decided_by: DecisionRef | None = Field(
        default=None, description="The flow version that decided (``decided`` only)."
    )
    fallback_reason: FallbackReason | None = None
    score: ScoreRecord | None = None
    assessment: AssessmentRecord | None = None
    verdict: VerdictRecord | None = None
    detections: list[DetectionRecord] = Field(
        default_factory=list, max_length=MAX_DETECTIONS_PER_ITEM
    )
    testing: bool = Field(default=False, description="A canary decision (never shown).")
    input_refs: list[InputRef] = Field(
        default_factory=list,
        max_length=MAX_INPUT_REFS,
        description="The inputs the decision used, ids only (lineage, ADR 0019 section 4): "
        "the subject and every id in its context, de-duplicated, at most 64. Empty for "
        "decisions from before the lineage.",
    )

    @model_validator(mode="after")
    def _consistent(self) -> "Decision":
        if len(set(self.input_refs)) != len(self.input_refs):
            msg = "input_refs are unique"
            raise ValueError(msg)
        spec = DECISION_POINTS[self.point]
        if (spec.capability, spec.stage) != (self.capability, self.stage):
            msg = "capability and stage are the decision point's"
            raise ValueError(msg)
        if subject_kind(self.subject) not in spec.subjects:
            msg = "the subject is not of a kind the decision point decides about"
            raise ValueError(msg)
        pending = self.status is DecisionStatus.PENDING
        if pending == (self.decided_at is not None):
            msg = "decided_at is set exactly when the decision is no longer pending"
            raise ValueError(msg)
        if self.decided_at is not None and self.decided_at < self.requested_at:
            msg = "decided_at is before requested_at"
            raise ValueError(msg)
        if (self.status is DecisionStatus.DECIDED) != (self.decided_by is not None):
            msg = "decided_by is set exactly for decisions of a flow"
            raise ValueError(msg)
        fell_back = self.status in (DecisionStatus.FALLBACK, DecisionStatus.FAILED)
        if fell_back != (self.fallback_reason is not None):
            msg = "a fallback or failed decision, and only one, names its reason"
            raise ValueError(msg)
        self._records(spec)
        return self

    def _records(self, spec: DecisionPointSpec) -> None:
        present = {
            DecisionRecordKind.SCORE: self.score is not None,
            DecisionRecordKind.ASSESSMENT: self.assessment is not None,
            DecisionRecordKind.VERDICT: self.verdict is not None,
            DecisionRecordKind.DETECTION: bool(self.detections),
        }
        if any(found for kind, found in present.items() if kind is not spec.record):
            msg = "only the decision point's record kind is set"
            raise ValueError(msg)
        has_record = present[spec.record]
        if self.status in (DecisionStatus.PENDING, DecisionStatus.FAILED) and has_record:
            msg = "a pending or failed decision has no record"
            raise ValueError(msg)
        if (
            self.status in (DecisionStatus.DECIDED, DecisionStatus.FALLBACK)
            and spec.record is not DecisionRecordKind.DETECTION
            and not has_record
        ):
            msg = "a decided decision carries its record"
            raise ValueError(msg)
        record = self.score or self.assessment or self.verdict
        subjects = [record.subject] if record is not None else []
        if any(s != self.subject for s in subjects) or any(
            d.subject != self.subject for d in self.detections
        ):
            msg = "the record is about the decision's subject"
            raise ValueError(msg)
        verdict = record.verdict if record is not None else None
        if verdict is not None and verdict not in spec.verdicts:
            msg = "the verdict is not one the decision point allows"
            raise ValueError(msg)


class DecisionPointStatus(ContractModel):
    """One decision point as the capability page shows it (SM-021): which flow decides
    in PROD, and what happens without one."""

    point: DecisionPoint
    capability: Capability
    stage: FlowStage
    record: DecisionRecordKind
    simple_name: str = Field(min_length=1, max_length=200)
    fallback: FallbackMode
    flow_id: Slug | None = Field(default=None, description="The decision flow, if any.")
    flow_name: str | None = Field(default=None, max_length=200)
    enabled: bool = False
    prod: DecisionRef | None = Field(
        default=None, description="The version PROD runs (``in_prod`` or ``degraded``)."
    )
    degraded: bool = False
    ambiguous: bool = Field(
        default=False, description="More than one enabled PROD flow: neither runs (LR-3)."
    )

    @model_validator(mode="after")
    def _consistent(self) -> "DecisionPointStatus":
        spec = DECISION_POINTS[self.point]
        if (spec.capability, spec.stage, spec.record) != (self.capability, self.stage, self.record):
            msg = "capability, stage and record are the decision point's"
            raise ValueError(msg)
        if self.prod is not None and self.prod.flow_id != self.flow_id:
            msg = "the PROD version is the flow's"
            raise ValueError(msg)
        if (self.flow_name is None) != (self.flow_id is None):
            msg = "flow_id and flow_name are set together"
            raise ValueError(msg)
        if self.degraded and self.prod is None:
            msg = "only a version in PROD is degraded"
            raise ValueError(msg)
        return self


def decision_point_status(point: DecisionPoint) -> DecisionPointStatus:
    """The status of ``point`` without any flow (the starting point of the API's view)."""
    spec = DECISION_POINTS[point]
    return DecisionPointStatus(
        point=point,
        capability=spec.capability,
        stage=spec.stage,
        record=spec.record,
        simple_name=spec.simple_name,
        fallback=spec.fallback,
    )
