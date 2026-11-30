"""Canary definitions: data, not code (``definitions.yaml``, LIVE L7 level 4, ADR 0015).

One definition per flow and per automation rule. It names the synthetic event to inject
into PROD's sources, in the product's own shape and in the **canary namespace** only
(``198.51.100.250`` to ``.254``, ``canary-*.example``, keys starting with ``canary-``,
``vibesoar_contracts.content_tests``), and the steps to check on the way through PROD.

Payload strings may hold these tokens, filled in per run:

- ``{run}``: 12 hex digits of the run id (unique external ids);
- ``{uuid}``: the run id;
- ``{at}``: the run's start, ISO 8601 in UTC;
- ``{atLocal}``: the same instant as ``YYYY-MM-DD HH:MM:SS +0000`` (the DLP gateway);
- ``{epoch}``: as the whole string only, the start in epoch seconds, as a number.

Loading validates every definition: exactly one subject, unique ids, the step options
consistent, and every IP address, domain and entity id named in the event in the reserved
canary format (``vibesoar_policy.testing.canary_lookalike``).

A **decision flow** (SIMPLE S3) has a ``decision`` instead of events: the decision point,
a canary subject (``user:canary-sample-{run}``), the context KNOTS would build for it
and the expected outcome. The run requests that decision in PROD (``testing``, bound to
the run) and checks that the PROD version decided it as expected, not the KNOTS
default (step ``decision_recorded``, the flow's step by default).

Every event canary also checks ``bronze_recorded`` (LY-011): its events are in Bronze
with the hash of the rendered payloads. It is never one of ``flowSteps`` (a Bronze
failure fails the canary, it never degrades a version), and it needs nothing in a
definition.

A **record canary** (NB-037) checks a Silver record notebook or a Gold notebook: it names
the notebook (``notebookId``, its flow ``<capability>--<stem>``) and what PROD's versions
must make of its registered items (``records``): the ``silver.<dataset>`` records of the
source's PROD Silver version and, for a Gold notebook, the ``gold.<capability>.<dataset>``
records of the PROD Gold version. The items are either **events** published into the
source's PROD stream (read by the source's own caller, or, with ``tick: true``, by a testing
``events`` tick the canary makes itself) or a **synthetic** batch of inventory items the
canary builds itself and hands straight to PROD's Silver version (``synthetic``: no product
call, nothing in Bronze). Its records are kept in ``canary_records`` only, never in
``silver_records`` or ``gold_records``.

The declared ``entityIds`` are the **explicit canary entity list** (security review
LR-1): a run registers its signal ids and these entities before it injects, and the
intake makes a signal ``testing`` only when it was registered and names nothing else
(``vibesoar_policy.testing.classify_signal``). The format alone never makes a signal
``testing``.
"""

import ipaddress
import re
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from typing import Final

import yaml
from pydantic import Field, JsonValue, model_validator

from vibesoar_connector_sdk import ConnectorEvent, InventoryItem
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import CanaryStepName, ContentSubject
from vibesoar_contracts.decisions import Decision, Verdict
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus, EntityKind, RiskClass
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.ids import ConnectorId, EntityId, Slug
from vibesoar_policy.testing import CanaryRegistration, canary_lookalike
from vibesoar_worker.detection.store import signal_id

MAX_EVENTS: Final = 5
EVENT_ID_PREFIX: Final = "canary-"
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_TOKEN = re.compile(r"\{(run|uuid|at|atLocal|epoch)\}")

FLOW_STEPS_DEFAULT: Final = (CanaryStepName.SIGNAL_STORED, CanaryStepName.WORK_ITEM_CORRELATED)
"""Steps whose failure is the flow's fault: a failing canary there degrades the version."""
DECISION_STEPS_DEFAULT: Final = (CanaryStepName.DECISION_RECORDED,)
"""A decision canary: a wrong or missing decision of the PROD version is its fault."""
SILVER_STEPS_DEFAULT: Final = (CanaryStepName.SILVER_RECORDED,)
"""A Silver record notebook's canary: no record of the PROD version is its fault."""
GOLD_STEPS_DEFAULT: Final = (CanaryStepName.GOLD_RECORDED,)
"""A Gold notebook's canary: no Gold record of the PROD version is its fault (a failing
Silver input is the input notebook's, never the Gold version's)."""
MAX_SYNTHETIC: Final = 5
DRY_RUN_OUTCOMES_DEFAULT: Final = ("would_start",)
_SUBJECT = re.compile(r"^(user|device|firewall_rule|mail|ticket|signal):[^\s/]{1,200}$")


class CanaryEventSpec(ContractModel):
    """One raw product event, published into the source like the product would."""

    kind: str = Field(pattern=r"^[a-z_][a-z_.]{1,39}$")
    payload: dict[str, JsonValue]
    entity_ids: list[EntityId] = Field(default_factory=list, max_length=20)


class ExpectedSection(ContractModel):
    kind: ContextSectionKind
    statuses: list[ContextStatus] = Field(default_factory=lambda: [ContextStatus.OK], min_length=1)


class ExpectedDryRun(ContractModel):
    rule_id: Slug
    outcomes: list[str] = Field(
        default_factory=lambda: list(DRY_RUN_OUTCOMES_DEFAULT),
        min_length=1,
        description="Accepted dry-run outcomes (``dry_run: <outcome>``).",
    )


class ExpectedCanaryDecision(ContractModel):
    """What the PROD version must decide about the canary subject (values of the
    definition itself, never of PROD)."""

    verdict: Verdict | None = None
    risk_class: RiskClass | None = None
    score_min: int | None = Field(default=None, ge=0, le=100)
    score_max: int | None = Field(default=None, ge=0, le=100)

    def mismatches(self, decision: Decision) -> list[str]:
        """Field names where ``decision`` differs (never the values)."""
        record = decision.score or decision.assessment or decision.verdict
        wrong: list[str] = []
        verdict = record.verdict if record is not None else None
        if self.verdict is not None and verdict is not self.verdict:
            wrong.append("verdict")
        risk = decision.assessment.risk_class if decision.assessment is not None else None
        if self.risk_class is not None and risk is not self.risk_class:
            wrong.append("riskClass")
        score = decision.score.score if decision.score is not None else None
        if (self.score_min is not None or self.score_max is not None) and (
            score is None
            or (self.score_min is not None and score < self.score_min)
            or (self.score_max is not None and score > self.score_max)
        ):
            wrong.append("score")
        return wrong


class CanaryDecisionSpec(ContractModel):
    """A decision canary: one decision requested in PROD about a canary subject."""

    point: DecisionPoint
    subject: str = Field(min_length=3, max_length=200, description="``{run}`` is filled.")
    context: dict[str, JsonValue] = Field(default_factory=dict)
    expect: ExpectedCanaryDecision = Field(default_factory=ExpectedCanaryDecision)


class SyntheticItem(ContractModel):
    """One inventory item of a synthetic batch, as the source's intake record mapping
    makes it (``InventoryItem``): only canary entities and keys, ``{run}`` filled."""

    entity_id: str = Field(min_length=3, max_length=200)
    kind: EntityKind
    display_name: str = Field(min_length=1, max_length=300)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class SyntheticBatch(ContractModel):
    """Inventory items the canary hands to a source's PROD Silver version as if its
    declared inventory request (``request``) had fetched them (NB-037, the user's decision
    for inputs no canary can publish into a product: a canary firewall rule, account or
    CMDB item in a bank's real product would be a real change)."""

    source_id: ConnectorId
    request: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    items: list[SyntheticItem] = Field(min_length=1, max_length=MAX_SYNTHETIC)


class ExpectedRecord(ContractModel):
    """A dataset whose records PROD must make of the canary's items: ``silver.<name>``
    (of ``sourceId``, default the canary's source) or ``gold.<capability>.<name>``."""

    dataset: str = Field(
        pattern=r"^(silver\.[a-z][a-z0-9_]{1,63}|gold\.[a-z_]+\.[a-z][a-z0-9_]{1,63})$"
    )
    source_id: ConnectorId | None = None
    min_count: int = Field(default=1, ge=1, le=50)


class ExpectedRecords(ContractModel):
    silver: list[ExpectedRecord] = Field(default_factory=list, max_length=10)
    gold: list[ExpectedRecord] = Field(default_factory=list, max_length=10)


class CanaryDefinition(ContractModel):
    id: Slug
    name: str = Field(min_length=1, max_length=200)
    flow_id: Slug | None = None
    automation_id: Slug | None = None
    source_id: ConnectorId | None = Field(default=None, description="Event canaries.")
    events: list[CanaryEventSpec] = Field(default_factory=list, max_length=MAX_EVENTS)
    decision: CanaryDecisionSpec | None = Field(
        default=None, description="Decision flow canaries (SIMPLE S3), instead of events."
    )
    work_item: bool = Field(
        default=True, description="A canary item tagged ``testing`` in ``knots-canary``."
    )
    context_sections: list[ExpectedSection] = Field(default_factory=list)
    require_flow_run: bool = Field(
        default=False,
        description="Context: a succeeded PROD run of the subject flow since the start "
        "(the enrich flow).",
    )
    automations: list[ExpectedDryRun] = Field(default_factory=list)
    flow_steps: list[CanaryStepName] = Field(default_factory=lambda: list(FLOW_STEPS_DEFAULT))
    notebook_id: str | None = Field(
        default=None,
        pattern=r"^[a-z_]+/(silver-[a-z0-9-]+|gold)$",
        description="A record canary: the Silver record notebook or Gold notebook it checks.",
    )
    tick: bool = Field(
        default=False,
        description="A record canary's events are read by a testing tick of the canary's own "
        "(the source has no caller that reads its events in PROD).",
    )
    synthetic: list[SyntheticBatch] = Field(default_factory=list, max_length=3)
    records: ExpectedRecords | None = None

    @model_validator(mode="before")
    @classmethod
    def _decision_steps(cls, data: object) -> object:
        if not isinstance(data, dict) or "flowSteps" in data or "flow_steps" in data:
            return data
        if data.get("decision") is not None:
            return {**data, "flowSteps": [s.value for s in DECISION_STEPS_DEFAULT]}
        notebook = data.get("notebookId", data.get("notebook_id"))
        if isinstance(notebook, str):
            steps = GOLD_STEPS_DEFAULT if notebook.endswith("/gold") else SILVER_STEPS_DEFAULT
            return {**data, "flowSteps": [s.value for s in steps]}
        return data

    @model_validator(mode="after")
    def _consistent(self) -> "CanaryDefinition":
        if (self.flow_id is None) == (self.automation_id is None):
            msg = "a canary names exactly one of flowId and automationId"
            raise ValueError(msg)
        if [bool(self.events), self.decision is not None, bool(self.synthetic)].count(True) != 1:
            msg = "a canary has either events, a decision or a synthetic batch"
            raise ValueError(msg)
        if bool(self.events) != (self.source_id is not None):
            msg = "an event canary names its source, a decision canary none"
            raise ValueError(msg)
        self._record_shape()
        if self.decision is not None:
            self._decision_shape(self.decision)
        if not self.work_item and (self.context_sections or self.automations):
            msg = "context sections and dry runs need the canary work item"
            raise ValueError(msg)
        if self.require_flow_run and self.flow_id is None:
            msg = "requireFlowRun is for flow canaries"
            raise ValueError(msg)
        if self.automation_id is not None and self.automation_id not in {
            a.rule_id for a in self.automations
        }:
            msg = "an automation canary checks the dry run of its own rule"
            raise ValueError(msg)
        kinds = [s.kind.value for s in self.context_sections]
        if len(set(kinds)) != len(kinds):
            msg = "context section kinds must be unique"
            raise ValueError(msg)
        for value in _strings(
            self.render_payloads(uuid.UUID(int=0), datetime(2026, 1, 1, tzinfo=UTC))
        ):
            outside = _outside_namespace(value)
            if outside is not None:
                msg = f"canary {self.id}: a {outside} outside the canary namespace"
                raise ValueError(msg)
        for batch in self.render_synthetic(uuid.UUID(int=0), datetime(2026, 1, 1, tzinfo=UTC)):
            for value in _strings([batch.item.model_dump(mode="json", by_alias=True)]):
                if _outside_namespace(value) is not None:
                    msg = f"canary {self.id}: a synthetic item leaves the canary namespace"
                    raise ValueError(msg)
        for entity_id in self.canary_entity_ids(uuid.UUID(int=0)):
            if not canary_lookalike(entity_id):
                msg = f"canary {self.id}: an entity id outside the canary namespace"
                raise ValueError(msg)
        return self

    def _record_shape(self) -> None:
        """A record canary (``notebookId``) and only one: its flow, items and records."""
        if self.notebook_id is None:
            if self.tick or self.synthetic or self.records is not None:
                msg = "tick, synthetic and records are for record canaries (notebookId)"
                raise ValueError(msg)
            return
        capability, _, stem = self.notebook_id.partition("/")
        if self.flow_id != f"{capability}--{stem}":
            msg = "a record canary's flowId is <capability>--<stem> of its notebookId"
            raise ValueError(msg)
        if self.work_item or self.context_sections or self.automations or self.require_flow_run:
            msg = "a record canary expects no work item (workItem: false)"
            raise ValueError(msg)
        if self.tick and not self.events:
            msg = "tick is for a record canary's events"
            raise ValueError(msg)
        records = self.records
        if records is None or not records.silver:
            msg = "a record canary expects Silver records"
            raise ValueError(msg)
        gold = stem == "gold"
        if gold != bool(records.gold):
            msg = "a Gold notebook's canary, and only one, expects Gold records"
            raise ValueError(msg)
        sources = self.item_sources()
        for expected in records.silver:
            source = expected.source_id or self.source_id
            if (
                source is None
                or source not in sources
                or not expected.dataset.startswith("silver.")
            ):
                msg = "an expected Silver record names a source of the canary's items"
                raise ValueError(msg)
        if not gold and sources != {stem.removeprefix("silver-")}:
            msg = "a Silver notebook's canary has items of its own source only"
            raise ValueError(msg)
        for expected in records.gold:
            if not expected.dataset.startswith(f"gold.{capability}.") or expected.source_id:
                msg = "an expected Gold record is a dataset of the notebook's capability"
                raise ValueError(msg)

    @property
    def is_record(self) -> bool:
        """A record canary (NB-037): a Silver record notebook's or a Gold notebook's."""
        return self.notebook_id is not None

    @property
    def is_gold(self) -> bool:
        return self.notebook_id is not None and self.notebook_id.endswith("/gold")

    def item_sources(self) -> set[str]:
        """The sources of the canary's items (its events' source, the synthetic batches')."""
        found = {b.source_id for b in self.synthetic}
        if self.source_id is not None and self.events:
            found.add(self.source_id)
        return found

    def synthetic_ids(self, run_id: uuid.UUID) -> list[str]:
        """Transport ids of the synthetic items (``canary-<run>-s<n>``), in batch order."""
        count = sum(len(b.items) for b in self.synthetic)
        return [f"{EVENT_ID_PREFIX}{run_id.hex[:12]}-s{index}" for index in range(count)]

    def render_synthetic(self, run_id: uuid.UUID, at: datetime) -> list["SyntheticRendered"]:
        """The run's synthetic items (``{run}`` and the other tokens filled)."""
        found: list[SyntheticRendered] = []
        ids = iter(self.synthetic_ids(run_id))
        for batch in self.synthetic:
            for item in batch.items:
                raw = _render(item.model_dump(mode="json", by_alias=True), run_id, at)
                found.append(
                    SyntheticRendered(
                        batch.source_id,
                        batch.request,
                        next(ids),
                        InventoryItem.model_validate(raw),
                    )
                )
        return found

    def _decision_shape(self, decision: CanaryDecisionSpec) -> None:
        if self.flow_id is None or self.context_sections or self.automations:
            msg = "a decision canary checks a flow's decision only"
            raise ValueError(msg)
        if self.require_flow_run or not set(self.flow_steps) <= set(DECISION_STEPS_DEFAULT):
            msg = "a decision canary's flow step is decision_recorded"
            raise ValueError(msg)
        subject = self.decision_subject(uuid.UUID(int=0))
        if not _SUBJECT.match(subject) or not canary_lookalike(subject):
            msg = f"canary {self.id}: the decision subject is outside the canary namespace"
            raise ValueError(msg)
        rendered = _render(
            dict(decision.context), uuid.UUID(int=0), datetime(2026, 1, 1, tzinfo=UTC)
        )
        for value in _strings([rendered]):
            if _outside_namespace(value) is not None:
                msg = f"canary {self.id}: the decision context leaves the canary namespace"
                raise ValueError(msg)

    def decision_subject(self, run_id: uuid.UUID) -> str:
        """The decision canary's subject for the run (``{run}`` filled)."""
        if self.decision is None:
            msg = "not a decision canary"
            raise ValueError(msg)
        return str(_render_value(self.decision.subject, run_id, datetime(2026, 1, 1, tzinfo=UTC)))

    def decision_context(self, run_id: uuid.UUID, at: datetime) -> dict[str, JsonValue]:
        if self.decision is None:
            msg = "not a decision canary"
            raise ValueError(msg)
        return _render(dict(self.decision.context), run_id, at)

    @property
    def subject(self) -> ContentSubject:
        return ContentSubject.FLOW if self.flow_id is not None else ContentSubject.AUTOMATION

    @property
    def subject_id(self) -> str:
        found = self.flow_id or self.automation_id
        assert found is not None  # noqa: S101 - the validator guarantees one subject
        return found

    def render_payloads(self, run_id: uuid.UUID, at: datetime) -> list[dict[str, JsonValue]]:
        return [_render(spec.payload, run_id, at) for spec in self.events]

    def event_ids(self, run_id: uuid.UUID) -> list[str]:
        """Transport ids of the run's events (``signal_id(source, event_id)`` finds the
        signals again)."""
        return [f"{EVENT_ID_PREFIX}{run_id.hex[:12]}-{index}" for index in range(len(self.events))]

    def _entity_ids(self, spec: CanaryEventSpec, run_id: uuid.UUID) -> list[str]:
        """The event's ``entityIds`` for the run (``{run}`` filled, e.g. a mail id)."""
        at = datetime(2026, 1, 1, tzinfo=UTC)
        return [str(_render_value(e, run_id, at)) for e in spec.entity_ids]

    def canary_entity_ids(self, run_id: uuid.UUID) -> list[str]:
        """The explicit canary entities of the run (every event's ``entityIds``; a
        decision canary's subject)."""
        if self.decision is not None:
            return [self.decision_subject(run_id)]
        if self.synthetic:
            at = datetime(2026, 1, 1, tzinfo=UTC)
            return sorted({s.item.entity_id for s in self.render_synthetic(run_id, at)})
        return sorted({e for spec in self.events for e in self._entity_ids(spec, run_id)})

    def signal_ids(self, run_id: uuid.UUID) -> list[str]:
        """The signals the run's events become (``signal_id(source, event id)``); for a
        synthetic batch, its items' ids the same way (LR-1: what the run registers)."""
        if self.synthetic:
            at = datetime(2026, 1, 1, tzinfo=UTC)
            return [
                str(signal_id(s.source_id, s.item_id)) for s in self.render_synthetic(run_id, at)
            ]
        if self.source_id is None:
            return []
        source = self.source_id
        return [str(signal_id(source, e)) for e in self.event_ids(run_id)]

    def registration(self, run_id: uuid.UUID) -> CanaryRegistration:
        """What the run registers before it injects (LR-1)."""
        return CanaryRegistration(
            run_id=str(run_id),
            signal_ids=frozenset(self.signal_ids(run_id)),
            entity_ids=frozenset(self.canary_entity_ids(run_id)),
        )

    def render(self, run_id: uuid.UUID, at: datetime) -> list[ConnectorEvent]:
        """The run's events, published at ``at``."""
        payloads = self.render_payloads(run_id, at)
        return [
            ConnectorEvent(
                id=event_id,
                kind=spec.kind,
                occurred_at=at,
                entity_ids=self._entity_ids(spec, run_id),
                payload=payload,
            )
            for event_id, spec, payload in zip(
                self.event_ids(run_id), self.events, payloads, strict=True
            )
        ]


@dataclass(frozen=True)
class SyntheticRendered:
    """One synthetic item of a run: its source, request, transport id and item."""

    source_id: str
    request: str
    item_id: str
    item: InventoryItem


class CanaryCatalog(ContractModel):
    canaries: list[CanaryDefinition] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def _unique(self) -> "CanaryCatalog":
        ids = [c.id for c in self.canaries]
        subjects = [(c.subject.value, c.subject_id) for c in self.canaries]
        if len(set(ids)) != len(ids) or len(set(subjects)) != len(subjects):
            msg = "canary ids and subjects must be unique"
            raise ValueError(msg)
        return self

    def for_notebook(self, notebook_id: str) -> CanaryDefinition | None:
        return next((c for c in self.canaries if c.notebook_id == notebook_id), None)

    def for_flow(self, flow_id: str) -> CanaryDefinition | None:
        return next((c for c in self.canaries if c.flow_id == flow_id), None)

    def for_automation(self, rule_id: str) -> CanaryDefinition | None:
        return next((c for c in self.canaries if c.automation_id == rule_id), None)

    def for_subject(self, subject: ContentSubject, subject_id: str) -> CanaryDefinition | None:
        if subject is ContentSubject.FLOW:
            return self.for_flow(subject_id)
        return self.for_automation(subject_id)


def load_catalog(text: str) -> CanaryCatalog:
    return CanaryCatalog.model_validate(yaml.safe_load(text))


@cache
def default_catalog() -> CanaryCatalog:
    text = resources.files(__package__).joinpath("definitions.yaml").read_text(encoding="utf-8")
    return load_catalog(text)


def _render(value: JsonValue, run_id: uuid.UUID, at: datetime) -> dict[str, JsonValue]:
    rendered = _render_value(value, run_id, at)
    if not isinstance(rendered, dict):
        msg = "a canary payload is a JSON object"
        raise TypeError(msg)
    return rendered


def _render_value(value: JsonValue, run_id: uuid.UUID, at: datetime) -> JsonValue:
    if isinstance(value, dict):
        return {k: _render_value(v, run_id, at) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_value(v, run_id, at) for v in value]
    if not isinstance(value, str):
        return value
    if value == "{epoch}":
        return int(at.timestamp())
    tokens = {
        "run": run_id.hex[:12],
        "uuid": str(run_id),
        "at": at.astimezone(UTC).isoformat(),
        "atLocal": at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S %z"),
        "epoch": str(int(at.timestamp())),
    }
    return _TOKEN.sub(lambda m: tokens[m.group(1)], value)


def _strings(values: Sequence[JsonValue]) -> Iterator[str]:
    stack: list[JsonValue] = list(values)
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _outside_namespace(value: str) -> str | None:
    """``"ip address"`` or ``"domain"`` when a payload string names one outside the
    canary namespace (never the value itself, NFR-07)."""
    for token in re.findall(r"[0-9A-Fa-f:.]{7,45}", value):
        try:
            address = ipaddress.ip_address(token)
        except ValueError:
            continue
        if not canary_lookalike(f"ip:{address}"):
            return "ip address"
    for domain in _EMAIL.findall(value):
        lowered = domain.lower()
        if lowered != "privatbank.example" and not canary_lookalike(f"domain:{lowered}"):
            return "domain"
    for word in re.findall(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.example\b", value):
        lowered = word.lower()
        last_two = ".".join(lowered.rsplit(".", 2)[-2:])
        if last_two == "privatbank.example":
            continue
        if not canary_lookalike(f"domain:{last_two}"):
            return "domain"
    return None
