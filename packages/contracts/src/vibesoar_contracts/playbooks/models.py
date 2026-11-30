"""Playbook definitions, runs and previews (VS-022).

A playbook is data: YAML files that parse into ``PlaybookDefinition``. Steps are
connector actions, conditions, approval gates and child tasks for other assignment
groups. Values in action parameters and child task titles may contain placeholders
``{{ inputs.<name> }}``, ``{{ config.<name> }}`` (FT-031: the playbook's configuration,
``configuration.py``) and ``{{ ticket.<field> }}``; nothing else is ever evaluated.
"""

import re
from collections.abc import Iterator
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import Field, model_validator

from vibesoar_contracts.base import ContractModel, JsonValue
from vibesoar_contracts.enums import Priority, RiskClass, TicketType
from vibesoar_contracts.ids import (
    ActionId,
    ConnectorId,
    EntityId,
    FieldName,
    GroupId,
    Slug,
    TicketId,
    UserId,
    Uuid,
)
from vibesoar_contracts.playbooks.configuration import (
    LIMIT_SUFFIX,
    PlaybookConfigInForce,
    PlaybookConfiguration,
)

TEMPLATE_RE = re.compile(r"\{\{\s*([^{}]*?)\s*\}\}")
"""A placeholder. ``{{ inputs.deviceId }}`` alone in a string keeps the input's JSON type."""

TICKET_FIELDS = ("id", "type", "priority", "classification", "state")
"""Ticket fields playbooks may read. Titles and descriptions are not among them (NFR-07)."""

INPUT_REF_RE = re.compile(r"^inputs\.([a-z][A-Za-z0-9]{1,63})$")
CONFIG_REF_RE = re.compile(r"^config\.([a-z][A-Za-z0-9]{1,63})$")
TICKET_REF_RE = re.compile(r"^ticket\.(" + "|".join(TICKET_FIELDS) + r")$")
STEP_REF_RE = re.compile(r"^steps\.([a-z][a-z0-9_-]{1,63})\.status$")

MAX_STEPS = 100
MAX_DEPTH = 3


class PlaybookMode(StrEnum):
    BUILTIN = "builtin"
    """KNOTS runs every step itself, through the action engine."""
    OVERLAY = "overlay"
    """An external SOAR runs the playbook; KNOTS starts it and tracks it."""


class PlaybookInputType(StrEnum):
    STRING = "string"
    STRING_LIST = "string_list"
    ENTITY_ID = "entity_id"
    ENTITY_IDS = "entity_ids"
    INTEGER = "integer"
    BOOLEAN = "boolean"


class ConditionOperator(StrEnum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    IN = "in"
    NOT_EMPTY = "not_empty"
    EMPTY = "empty"


class PlaybookRunStatus(StrEnum):
    RUNNING = "running"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"


class StepStatus(StrEnum):
    PENDING = "pending"
    SKIPPED = "skipped"
    QUEUED = "queued"
    RUNNING = "running"
    WAITING_FOR_APPROVAL = "waiting_for_approval"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"


class StepKind(StrEnum):
    ACTION = "action"
    APPROVAL = "approval"
    CHILD_TASK = "child_task"
    CONDITION = "condition"


class OverlayStatus(StrEnum):
    STARTED = "started"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class PlaybookInput(ContractModel):
    name: FieldName
    title: str = Field(min_length=1, max_length=200)
    type: PlaybookInputType
    required: bool = True
    default: JsonValue = None


def is_reference(path: str) -> bool:
    return bool(INPUT_REF_RE.match(path) or CONFIG_REF_RE.match(path) or TICKET_REF_RE.match(path))


class Condition(ContractModel):
    """``var`` is ``inputs.<name>``, ``config.<name>``, ``ticket.<field>`` or
    ``steps.<stepId>.status``."""

    var: str = Field(min_length=3, max_length=200)
    op: ConditionOperator
    value: JsonValue = None

    @model_validator(mode="after")
    def _check(self) -> "Condition":
        if not (is_reference(self.var) or STEP_REF_RE.match(self.var)):
            msg = (
                "var must be inputs.<name>, config.<name>, ticket.<field> or steps.<stepId>.status"
            )
            raise ValueError(msg)
        needs_value = self.op in (
            ConditionOperator.EQUALS,
            ConditionOperator.NOT_EQUALS,
            ConditionOperator.IN,
        )
        if needs_value and self.value is None:
            msg = f"operator {self.op.value} needs a value"
            raise ValueError(msg)
        if self.op is ConditionOperator.IN and not isinstance(self.value, list):
            msg = "operator in needs a list value"
            raise ValueError(msg)
        return self


class ActionStep(ContractModel):
    """Run one catalog action through the action engine (approvals, blast radius, audit)."""

    type: Literal["action"] = "action"
    id: Slug
    title: str = Field(min_length=1, max_length=200)
    action_id: ActionId
    params: dict[str, JsonValue] = Field(default_factory=dict)
    continue_on_failure: bool = False
    blast_radius: str | None = Field(
        default=None,
        max_length=100,
        description="``{{ config.<name>Limit }}``: the step's limit is the smallest of the "
        "catalog's, the action kind's ceiling and this configured value (FT-031).",
    )


class ApprovalGateStep(ContractModel):
    """Stop until ``approvals`` different people approved (never the playbook's starter)."""

    type: Literal["approval"] = "approval"
    id: Slug
    title: str = Field(min_length=1, max_length=200)
    approvals: int = Field(default=1, ge=1, le=2)


class ChildTaskStep(ContractModel):
    """Create a child ticket for another assignment group, linked to the playbook's ticket."""

    type: Literal["child_task"] = "child_task"
    id: Slug
    title: str = Field(min_length=1, max_length=200)
    ticket_type: TicketType
    assignment_group_id: GroupId
    priority: Priority = Priority.MEDIUM
    task_title: str = Field(min_length=1, max_length=300)


class ConditionStep(ContractModel):
    """Run ``then`` when ``when`` holds, else ``otherwise``."""

    type: Literal["condition"] = "condition"
    id: Slug
    title: str = Field(min_length=1, max_length=200)
    when: Condition
    then: list["PlaybookStep"] = Field(default_factory=list, max_length=MAX_STEPS)
    otherwise: list["PlaybookStep"] = Field(default_factory=list, max_length=MAX_STEPS)

    @model_validator(mode="after")
    def _has_branch(self) -> "ConditionStep":
        if not self.then and not self.otherwise:
            msg = "a condition needs steps in then or otherwise"
            raise ValueError(msg)
        return self


type PlaybookStep = Annotated[
    ActionStep | ApprovalGateStep | ChildTaskStep | ConditionStep, Field(discriminator="type")
]


class OverlayTarget(ContractModel):
    connector_id: ConnectorId
    external_playbook_id: str = Field(min_length=1, max_length=200)


def walk_steps(steps: list[PlaybookStep], depth: int = 1) -> Iterator[tuple[PlaybookStep, int]]:
    """Every step in run order, branches included, with its nesting depth."""
    for step in steps:
        yield step, depth
        if isinstance(step, ConditionStep):
            yield from walk_steps(step.then, depth + 1)
            yield from walk_steps(step.otherwise, depth + 1)


def template_refs(value: JsonValue) -> Iterator[str]:
    if isinstance(value, str):
        for match in TEMPLATE_RE.finditer(value):
            yield match.group(1)
    elif isinstance(value, list):
        for item in value:
            yield from template_refs(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from template_refs(item)


class PlaybookDefinition(ContractModel):
    id: Slug
    version: int = Field(ge=1)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    applies_to: list[TicketType] = Field(min_length=1)
    mode: PlaybookMode = PlaybookMode.BUILTIN
    overlay: OverlayTarget | None = None
    inputs: list[PlaybookInput] = Field(default_factory=list, max_length=50)
    configuration: PlaybookConfiguration | None = Field(
        default=None,
        description="What may be configured, within which bounds (FT-031). The values are "
        "the response domain's; without a configuration the playbook takes none.",
    )
    steps: list[PlaybookStep] = Field(default_factory=list, max_length=MAX_STEPS)

    @model_validator(mode="after")
    def _consistent(self) -> "PlaybookDefinition":
        if self.mode is PlaybookMode.OVERLAY:
            if self.overlay is None or self.steps:
                msg = "an overlay playbook names its external target and has no steps"
                raise ValueError(msg)
            return self
        if self.overlay is not None or not self.steps:
            msg = "a builtin playbook has steps and no overlay target"
            raise ValueError(msg)
        names = [i.name for i in self.inputs]
        if len(set(names)) != len(names):
            msg = "input names must be unique"
            raise ValueError(msg)
        declared = set(names)
        configured = set() if self.configuration is None else self.configuration.names()
        seen: set[str] = set()
        for count, (step, depth) in enumerate(walk_steps(self.steps), start=1):
            if depth > MAX_DEPTH or count > MAX_STEPS:
                msg = f"at most {MAX_STEPS} steps and {MAX_DEPTH} levels of conditions"
                raise ValueError(msg)
            if step.id in seen:
                msg = f"step id {step.id!r} is used twice"
                raise ValueError(msg)
            for ref in _step_refs(step):
                _check_ref(ref, declared, configured, seen, step.id)
            if isinstance(step, ActionStep) and step.blast_radius is not None:
                self._check_blast_radius(step)
            seen.add(step.id)
        return self

    def _check_blast_radius(self, step: "ActionStep") -> None:
        whole = TEMPLATE_RE.fullmatch((step.blast_radius or "").strip())
        match = None if whole is None else CONFIG_REF_RE.match(whole.group(1))
        name = None if match is None else match.group(1)
        if name is None or not name.endswith(LIMIT_SUFFIX) or self.configuration is None:
            msg = f"step {step.id!r}: blastRadius is {{{{ config.<name>Limit }}}}"
            raise ValueError(msg)
        if name not in self.configuration.json_schema.properties:
            msg = f"step {step.id!r} uses undeclared configuration {name!r}"
            raise ValueError(msg)

    def blast_radius_key(self, step: "ActionStep") -> str | None:
        """The configuration key of a step's ``blastRadius``, if it has one."""
        whole = TEMPLATE_RE.fullmatch((step.blast_radius or "").strip())
        match = None if whole is None else CONFIG_REF_RE.match(whole.group(1))
        return None if match is None else match.group(1)

    def step_ids(self) -> list[str]:
        return [step.id for step, _ in walk_steps(self.steps)]


def _step_refs(step: PlaybookStep) -> Iterator[str]:
    if isinstance(step, ActionStep):
        yield from template_refs(step.params)
    elif isinstance(step, ChildTaskStep):
        yield from template_refs(step.task_title)
    elif isinstance(step, ConditionStep):
        yield step.when.var


def _check_ref(
    ref: str, declared: set[str], configured: set[str], earlier: set[str], step_id: str
) -> None:
    if match := INPUT_REF_RE.match(ref):
        if match.group(1) not in declared:
            msg = f"step {step_id!r} uses undeclared input {match.group(1)!r}"
            raise ValueError(msg)
        return
    if match := CONFIG_REF_RE.match(ref):
        if match.group(1) not in configured:
            msg = f"step {step_id!r} uses undeclared configuration {match.group(1)!r}"
            raise ValueError(msg)
        return
    if TICKET_REF_RE.match(ref):
        return
    if match := STEP_REF_RE.match(ref):
        if match.group(1) not in earlier:
            msg = f"step {step_id!r} reads step {match.group(1)!r}, which does not run before it"
            raise ValueError(msg)
        return
    msg = f"step {step_id!r} uses an unknown placeholder"
    raise ValueError(msg)


class PlaybookStart(ContractModel):
    """Start a playbook on a ticket. The same key starts the same run only once."""

    playbook_id: Slug
    inputs: dict[str, JsonValue] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=8, max_length=128)


class PlaybookStepState(ContractModel):
    step_id: Slug
    kind: StepKind
    title: str = Field(min_length=1, max_length=200)
    status: StepStatus
    action_id: ActionId | None = None
    action_run_id: Uuid | None = None
    targets: list[EntityId] = Field(default_factory=list)
    branch: Literal["then", "otherwise"] | None = None
    child_ticket_id: TicketId | None = None


class PlaybookRunRef(ContractModel):
    """Everything needed to continue a run; the step states are derived from action runs."""

    id: Uuid
    playbook_id: Slug
    playbook_version: int = Field(ge=1)
    ticket_id: TicketId
    started_by: UserId
    inputs: dict[str, JsonValue] = Field(default_factory=dict)
    configuration: PlaybookConfigInForce | None = Field(
        default=None,
        description="The configuration the run started with; it keeps it (FT-031). Absent "
        "on a run started before configuration: the configuration in force decides.",
    )


class PlaybookRun(ContractModel):
    id: Uuid
    playbook_id: Slug
    playbook_version: int = Field(ge=1)
    ticket_id: TicketId
    started_by: UserId
    inputs: dict[str, JsonValue] = Field(default_factory=dict)
    mode: PlaybookMode
    status: PlaybookRunStatus
    current_step_id: Slug | None = None
    steps: list[PlaybookStepState] = Field(default_factory=list)
    overlay: "OverlayRun | None" = None
    configuration: PlaybookConfigInForce | None = None

    def ref(self) -> PlaybookRunRef:
        """What ``advance`` needs to continue this run."""
        return PlaybookRunRef(
            id=self.id,
            playbook_id=self.playbook_id,
            playbook_version=self.playbook_version,
            ticket_id=self.ticket_id,
            started_by=self.started_by,
            inputs=dict(self.inputs),
            configuration=self.configuration,
        )


class OverlayRun(ContractModel):
    connector_id: ConnectorId
    external_playbook_id: str = Field(min_length=1, max_length=200)
    external_run_id: str | None = Field(default=None, min_length=1, max_length=200)
    status: OverlayStatus


class PlaybookPreviewItem(ContractModel):
    step_id: Slug
    kind: StepKind
    title: str = Field(min_length=1, max_length=200)
    depth: int = Field(ge=1, le=MAX_DEPTH)
    will_run: bool | None = Field(
        description="False if a condition already rules the step out, null if unknown yet."
    )
    action_id: ActionId | None = None
    connector_id: ConnectorId | None = None
    risk_class: RiskClass | None = None
    params: dict[str, JsonValue] = Field(default_factory=dict)
    targets: list[EntityId] = Field(default_factory=list)
    blast_radius_limit: int | None = Field(default=None, ge=1)
    exceeds_blast_radius: bool = False
    approvals_needed: int = Field(default=0, ge=0)
    approval_reasons: list[str] = Field(default_factory=list)
    ticket_type: TicketType | None = None
    assignment_group_id: GroupId | None = None
    error: str | None = Field(default=None, max_length=1000)


class PlaybookPreview(ContractModel):
    playbook_id: Slug
    playbook_version: int = Field(ge=1)
    ticket_id: TicketId
    mode: PlaybookMode
    items: list[PlaybookPreviewItem] = Field(default_factory=list)
    targets: list[EntityId] = Field(default_factory=list, description="Distinct, all steps.")
    approvals_needed: int = Field(ge=0)
    ready: bool = Field(
        description="False if a step that may run has an error; then nothing may start."
    )
    configuration: PlaybookConfigInForce | None = Field(
        default=None, description="The configuration in force for this preview (FT-031)."
    )


ConditionStep.model_rebuild()
PlaybookDefinition.model_rebuild()
PlaybookRun.model_rebuild()
