"""The bank's access suite: named cases in content, and their runner (ADR 0017 section 3).

A suite file is ``config/<domain>/tests/<suite>.yaml``::

    suite: soc-firewall-read
    why: GP-009, decision of the user on 2026-11-01 (no security by obscurity)
    people: # synthetic subjects, never real users
      l1: { roles: [analyst_l1], teams: [soc-l1], clearance: confidential }
    resources:
      fw-request: { kind: ticket, type: firewall_request, state: waiting_for_approval,
                    classification: internal, team: network-security }
      fw-confidential: { like: fw-request, classification: confidential }
    cases:
      - { id: l1-reads-any-fw-request, who: l1, do: ticket.read, on: fw-request,
          expect: allow, pinned: true }

``people`` are synthetic subjects (their key is their user id), ``resources`` synthetic
work items; ``like`` copies another resource and changes what it lists. A resource names
people by their key (``requester: l1``). Each case has an ``id``, ``who``, ``do`` (an
action), ``on``, ``expect`` (``allow``, ``deny`` or ``allow_masked``), optionally the
expected ``reason`` of a denial, ``pinned`` (it also guards rollbacks) and a ``why``.

The runner is pure: it decides every case with ``can()`` under the given ``PolicySet``.
Results are case ids, expectations and reason codes only, never a value. It runs at sync,
at every load in every process (the canary of configuration) and in CI
(``make config-test``). The same YAML reader as for the documents refuses anchors,
aliases, tags and duplicate keys.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Self

from pydantic import Field, model_validator

from vibesoar_contracts.config import (
    MAX_CASES,
    MAX_DOCUMENT_BYTES,
    AccessCase,
    AccessExpectation,
    CaseId,
    ReasonCode,
    SuiteId,
)
from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_policy.active import use_policy
from vibesoar_policy.config.compiler import pipeline_key_refusals
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, Refusal, RefusalReason
from vibesoar_policy.config.schema import DocumentModel, Topic, validate
from vibesoar_policy.config.yaml_safe import read_yaml
from vibesoar_policy.engine import can
from vibesoar_policy.model import (
    Action,
    Actor,
    ApprovalRecord,
    Context,
    Decision,
    InsiderCaseFacts,
    PendingStep,
    Reason,
    Resource,
    ResourceKind,
    TicketScope,
)
from vibesoar_policy.need_to_know import need_to_know_grant
from vibesoar_policy.policy_set import PolicySet

R = RefusalReason
_FEW = 32


class PersonDocument(DocumentModel):
    roles: list[Role] = Field(max_length=_FEW)
    teams: list[SuiteId] = Field(default_factory=list, max_length=_FEW)
    clearance: Classification = Classification.INTERNAL
    need_to_know: list[Topic] = Field(default_factory=list, max_length=_FEW)
    """Topics granted to the person (``need-to-know:<topic>``)."""
    reveal: list[SuiteId] = Field(default_factory=list, max_length=_FEW)
    """Resources the person holds a ``reveal:ticket:<id>`` grant for."""


class ApprovalDocument(DocumentModel):
    step: int = Field(ge=1, le=8)
    by: SuiteId
    approved: bool = True


class ProvenanceDocument(DocumentModel):
    team: SuiteId | None = None
    assignee: SuiteId | None = None


class PendingStepDocument(DocumentModel):
    roles: list[Role] = Field(min_length=1, max_length=_FEW)
    team: SuiteId


class InsiderDocument(DocumentModel):
    """The facts of an insider case (ADR 0029 IR3): who is named on it, the steps waiting
    on it and the readers of an active reveal."""

    named: list[SuiteId] = Field(default_factory=list, max_length=_FEW)
    pending: list[PendingStepDocument] = Field(default_factory=list, max_length=8)
    revealed_to: list[SuiteId] = Field(default_factory=list, max_length=_FEW)


class ResourceDocument(DocumentModel):
    """A synthetic resource. Every field is optional so that ``like`` can copy one."""

    like: SuiteId | None = None
    kind: ResourceKind | None = None
    type: TicketType | None = None
    state: SuiteId | None = None
    classification: Classification | None = None
    team: SuiteId | None = None
    assignee: SuiteId | None = None
    requester: SuiteId | None = None
    creator: SuiteId | None = None
    data_owner: SuiteId | None = None
    requested_for: SuiteId | None = None
    watchers: list[SuiteId] | None = Field(default=None, max_length=_FEW)
    mentioned: list[SuiteId] | None = Field(default=None, max_length=_FEW)
    approvers: list[SuiteId] | None = Field(default=None, max_length=_FEW)
    step_assignees: list[SuiteId] | None = Field(default=None, max_length=8)
    approvals: list[ApprovalDocument] | None = Field(default=None, max_length=8)
    """Decisions already taken on it, in order (four-eyes cases)."""
    risk_class: RiskClass | None = None
    destructive: bool | None = None
    target_count: int | None = Field(default=None, ge=0, le=10_000)
    blast_radius_limit: int | None = Field(default=None, ge=0, le=10_000)
    provenance: list[ProvenanceDocument] | None = Field(default=None, max_length=_FEW)
    breach_children: list[ProvenanceDocument] | None = Field(default=None, max_length=_FEW)
    """The ``data_breach`` children of an incident (team, assignee): ``breach_parent``."""
    linked_ticket: bool | None = None
    """A signal linked to a work item (it then carries the work item's scope)."""
    canary: bool | None = None
    insider: InsiderDocument | None = None


class CaseDocument(DocumentModel):
    id: CaseId
    who: SuiteId
    do: str = Field(pattern=r"^[a-z_]+\.[a-z_]+$")
    on: SuiteId
    expect: AccessExpectation
    reason: ReasonCode | None = None
    pinned: bool = False
    why: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _reason_for_denials(self) -> Self:
        if self.reason is not None and self.expect is not AccessExpectation.DENY:
            msg = "only a denial names its reason"
            raise ValueError(msg)
        return self


class SuiteDocument(DocumentModel):
    suite: SuiteId
    why: str = Field(min_length=1, max_length=500)
    people: dict[SuiteId, PersonDocument] = Field(max_length=256)
    resources: dict[SuiteId, ResourceDocument] = Field(max_length=256)
    cases: list[CaseDocument] = Field(min_length=1, max_length=MAX_CASES)


@dataclass(frozen=True)
class SuiteCase:
    """One case, resolved: the contract case and what ``can()`` is asked."""

    case: AccessCase
    subject: Actor
    action: Action
    resource: Resource
    context: Context


@dataclass(frozen=True)
class AccessSuite:
    suite: str
    cases: tuple[SuiteCase, ...]

    @property
    def case_ids(self) -> tuple[str, ...]:
        return tuple(c.case.id for c in self.cases)


def _resolve_resources(
    document: SuiteDocument, name: str
) -> tuple[dict[str, ResourceDocument], list[Refusal]]:
    """Every resource with its ``like`` chain applied; cycles and unknown names refused."""
    resolved: dict[str, ResourceDocument] = {}
    refusals: list[Refusal] = []

    def resolve(key: str, seen: tuple[str, ...]) -> ResourceDocument | None:
        if key in resolved:
            return resolved[key]
        spec = document.resources[key]
        if spec.like is None:
            resolved[key] = spec
            return spec
        if spec.like in seen:
            refusals.append(Refusal(f"{name}.resources.{key}.like", R.LIKE_CYCLE))
            return None
        if spec.like not in document.resources:
            refusals.append(Refusal(f"{name}.resources.{key}.like", R.UNKNOWN_REFERENCE))
            return None
        base = resolve(spec.like, (*seen, key))
        if base is None:
            return None
        own = {name: getattr(spec, name) for name in spec.model_fields_set - {"like"}}
        merged = base.model_copy(update=own)
        resolved[key] = merged
        return merged

    for key in document.resources:
        resolve(key, ())
    return resolved, refusals


def _people_refs(spec: ResourceDocument) -> list[tuple[str, str]]:
    """Every person a resource names, with the field that names them."""
    single = (
        ("assignee", spec.assignee),
        ("requester", spec.requester),
        ("creator", spec.creator),
        ("data_owner", spec.data_owner),
        ("requested_for", spec.requested_for),
    )
    refs = [(name, person) for name, person in single if person is not None]
    for name, people in (
        ("watchers", spec.watchers),
        ("mentioned", spec.mentioned),
        ("approvers", spec.approvers),
        ("step_assignees", spec.step_assignees),
    ):
        refs += [(name, person) for person in people or []]
    refs += [("approvals", a.by) for a in spec.approvals or []]
    refs += [("provenance", p.assignee) for p in spec.provenance or [] if p.assignee]
    refs += [("breach_children", p.assignee) for p in spec.breach_children or [] if p.assignee]
    if spec.insider is not None:
        refs += [("insider", person) for person in spec.insider.named + spec.insider.revealed_to]
    return refs


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.title() for part in rest)


def _resource(key: str, spec: ResourceDocument) -> Resource:
    kind = spec.kind or ResourceKind.TICKET
    return Resource(
        kind=kind,
        id=key,
        ticket_id=key if kind is ResourceKind.SIGNAL and spec.linked_ticket else None,
        ticket_type=spec.type,
        state=spec.state,
        classification=spec.classification or Classification.INTERNAL,
        assignment_group_id=spec.team,
        assignee_id=spec.assignee,
        requester_id=spec.requester,
        creator_id=spec.creator,
        data_owner_id=spec.data_owner,
        risk_class=spec.risk_class,
        destructive=bool(spec.destructive),
        target_count=spec.target_count or 0,
        blast_radius_limit=spec.blast_radius_limit,
        requested_for_id=spec.requested_for,
        watcher_ids=frozenset(spec.watchers or []),
        approver_ids=frozenset(spec.approvers or []),
        mentioned_ids=frozenset(spec.mentioned or []),
        step_assignees=tuple(spec.step_assignees or []),
        provenance_links=tuple(
            TicketScope(assignment_group_id=p.team, assignee_id=p.assignee)
            for p in spec.provenance or []
        ),
        breach_children=tuple(
            TicketScope(assignment_group_id=p.team, assignee_id=p.assignee)
            for p in spec.breach_children or []
        ),
        insider=None
        if spec.insider is None
        else InsiderCaseFacts(
            named_ids=frozenset(spec.insider.named),
            pending_steps=tuple(
                PendingStep(frozenset(p.roles), p.team) for p in spec.insider.pending
            ),
            revealed_to=frozenset(spec.insider.revealed_to),
        ),
        canary_item=bool(spec.canary),
    )


def _subject(key: str, person: PersonDocument) -> Actor:
    grants = {need_to_know_grant(topic) for topic in person.need_to_know}
    grants |= {f"reveal:ticket:{resource}" for resource in person.reveal}
    return Actor(
        user_id=key,
        roles=frozenset(person.roles),
        group_ids=frozenset(person.teams),
        max_classification=person.clearance,
        grants=frozenset(grants),
    )


def suite_from_document(document: SuiteDocument, name: str) -> AccessSuite:
    """Resolve a parsed suite. ``name`` is its file name, used in refusal paths."""
    resources, refusals = _resolve_resources(document, name)
    for key, spec in resources.items():
        refusals += [
            Refusal(f"{name}.resources.{key}.{_camel(field_name)}", R.UNKNOWN_REFERENCE)
            for field_name, person in _people_refs(spec)
            if person not in document.people
        ]
    seen: set[str] = set()
    cases: list[SuiteCase] = []
    for number, entry in enumerate(document.cases):
        path = f"{name}.cases[{number}]"
        if entry.id in seen:
            refusals.append(Refusal(f"{path}.id", R.DUPLICATE_VALUE))
        seen.add(entry.id)
        if entry.who not in document.people:
            refusals.append(Refusal(f"{path}.who", R.UNKNOWN_REFERENCE))
        if entry.on not in resources:
            refusals.append(Refusal(f"{path}.on", R.UNKNOWN_REFERENCE))
        try:
            action = Action(entry.do)
        except ValueError:
            refusals.append(Refusal(f"{path}.do", R.UNKNOWN_VALUE))
            continue
        if entry.who not in document.people or entry.on not in resources:
            continue
        resource_spec = resources[entry.on]
        cases.append(
            SuiteCase(
                case=AccessCase(
                    id=entry.id,
                    who=entry.who,
                    do=entry.do,
                    on=entry.on,
                    expect=entry.expect,
                    reason=entry.reason,
                    pinned=entry.pinned,
                ),
                subject=_subject(entry.who, document.people[entry.who]),
                action=action,
                resource=_resource(entry.on, resource_spec),
                context=Context(
                    approvals=tuple(
                        ApprovalRecord(a.step, a.by, a.approved)
                        for a in resource_spec.approvals or []
                    )
                ),
            )
        )
    if refusals:
        raise ConfigRefusedError(refusals)
    return AccessSuite(document.suite, tuple(cases))


def load_suite(name: str, raw: bytes) -> AccessSuite:
    """One suite file. ``name`` is the file name without ``.yaml`` (it names paths).
    Raises :class:`ConfigRefusedError` with every refusal and its path."""
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ConfigRefusedError([Refusal(name, R.TOO_LARGE)])
    data = read_yaml(name, raw)
    data, pipeline = pipeline_key_refusals(name, data)
    parsed = validate(SuiteDocument, name, data)
    refusals = list(pipeline) + (parsed if isinstance(parsed, list) else [])
    if isinstance(parsed, SuiteDocument):
        refusals += _pipeline_actions(parsed, name)
    if refusals or isinstance(parsed, list):
        raise ConfigRefusedError(refusals)
    if parsed.suite != name:
        raise ConfigRefusedError([Refusal(f"{name}.suite", R.INVALID_VALUE)])
    return suite_from_document(parsed, name)


def _pipeline_actions(document: SuiteDocument, name: str) -> list[Refusal]:
    """A case about ``config.*`` has no rule to test: those rights are code (G17)."""
    return [
        Refusal(f"{name}.cases[{n}].do", R.PIPELINE_RIGHTS_IN_CODE, Guardrail.G17)
        for n, case in enumerate(document.cases)
        if case.do.startswith("config.")
    ]


def load_suites(files: Mapping[str, bytes]) -> tuple[AccessSuite, ...]:
    """Every suite file of a domain (``{"soc-firewall-read": <bytes>, ...}``), at most
    256 KiB in all. Case ids are unique across the suites."""
    total = 0
    refusals: list[Refusal] = []
    suites: list[AccessSuite] = []
    for name in sorted(files):
        total += len(files[name])
        if total > MAX_DOCUMENT_BYTES:
            raise ConfigRefusedError([Refusal(name, R.TOO_LARGE)])
        try:
            suites.append(load_suite(name, files[name]))
        except ConfigRefusedError as error:
            refusals += error.refusals
    seen: set[str] = set()
    for suite in suites:
        for number, case_id in enumerate(suite.case_ids):
            if case_id in seen:
                refusals.append(Refusal(f"{suite.suite}.cases[{number}].id", R.DUPLICATE_VALUE))
            seen.add(case_id)
    if refusals:
        raise ConfigRefusedError(refusals)
    return tuple(suites)


@dataclass(frozen=True)
class CaseFailure:
    """A case that failed: its id, what it expected and what happened (codes only)."""

    case_id: str
    expected: AccessExpectation
    got: AccessExpectation
    reason: str
    """The decision's reason code."""


@dataclass(frozen=True)
class SuiteResult:
    cases_total: int
    passed_case_ids: tuple[str, ...] = ()
    failures: tuple[CaseFailure, ...] = ()
    pinned_case_ids: tuple[str, ...] = ()
    reasons: dict[str, str] = field(default_factory=dict)
    """Every case's decision reason code, by case id."""

    @property
    def passed(self) -> bool:
        return not self.failures

    @property
    def failed_case_ids(self) -> tuple[str, ...]:
        return tuple(f.case_id for f in self.failures)

    @property
    def failed_pinned_case_ids(self) -> tuple[str, ...]:
        pinned = set(self.pinned_case_ids)
        return tuple(f.case_id for f in self.failures if f.case_id in pinned)


def outcome(decision: Decision) -> AccessExpectation:
    if not decision.allowed:
        return AccessExpectation.DENY
    if decision.reason is Reason.ALLOWED_MASKED:
        return AccessExpectation.ALLOW_MASKED
    return AccessExpectation.ALLOW


def _passes(case: AccessCase, decision: Decision) -> bool:
    if outcome(decision) is not case.expect:
        return False
    return case.reason is None or decision.reason.value == case.reason


def run_suites(
    policy: PolicySet, suites: Iterable[AccessSuite], *, pinned_only: bool = False
) -> SuiteResult:
    """Decide every case under ``policy``. ``pinned_only``: the cases that guard a
    rollback only (``config_rollback_allowed``)."""
    passed: list[str] = []
    failures: list[CaseFailure] = []
    pinned: list[str] = []
    reasons: dict[str, str] = {}
    total = 0
    with use_policy(policy):
        for suite in suites:
            for item in suite.cases:
                case = item.case
                if pinned_only and not case.pinned:
                    continue
                total += 1
                if case.pinned:
                    pinned.append(case.id)
                decision = can(item.subject, item.action, item.resource, item.context)
                reasons[case.id] = decision.reason.value
                if _passes(case, decision):
                    passed.append(case.id)
                else:
                    failures.append(
                        CaseFailure(case.id, case.expect, outcome(decision), decision.reason.value)
                    )
    return SuiteResult(total, tuple(passed), tuple(failures), tuple(pinned), reasons)


@dataclass(frozen=True)
class SuiteComparison:
    """A candidate suite against the PROD suite: removed cases are refused
    (``access_case_removed``), changed expectations need the owner approval."""

    removed_case_ids: tuple[str, ...]
    changed_case_ids: tuple[str, ...]
    added_case_ids: tuple[str, ...]


def compare_suites(
    prod: Sequence[AccessSuite], candidate: Sequence[AccessSuite]
) -> SuiteComparison:
    def cases(suites: Sequence[AccessSuite]) -> dict[str, AccessCase]:
        return {item.case.id: item.case for suite in suites for item in suite.cases}

    before, after = cases(prod), cases(candidate)
    changed = [
        case_id
        for case_id in sorted(set(before) & set(after))
        if assertion(before[case_id]) != assertion(after[case_id])
    ]
    return SuiteComparison(
        removed_case_ids=tuple(sorted(set(before) - set(after))),
        changed_case_ids=tuple(changed),
        added_case_ids=tuple(sorted(set(after) - set(before))),
    )


def assertion(case: AccessCase) -> tuple[str, str, str, str, str | None, bool]:
    """What a case asserts: who, what, on what, the expectation, its reason, pinned."""
    return (case.who, case.do, case.on, case.expect.value, case.reason, case.pinned)
