"""The guardrail suite: a sweep of every compiled candidate (ADR 0017 section 3).

Code, not content: no document edits it. :func:`guardrail_sweep` decides, with the
candidate as the active policy,

- every role set one person eligible for every role can hold (``reachable_role_sets``),
- x every action,
- x a synthetic resource grid: every ticket type x classification x relation (none,
  team, assignee, requester, creator, data owner, requested-for, watcher, mentioned,
  approver) x canary item or not, for the kinds the action applies to,

and asserts the invariants of G1 to G14 on the answers, for example: an admin adds no
business data to any role set, an auditor adds no mutation, a watch or a mention never
gains anything, a requester never decides their own request, a canary item is only read
and only by ``soc_lead`` or ``auditor``, nothing above clearance is read unmasked, and an
action on the wrong kind of resource is always denied.

The same sweep runs on the baseline in CI. If today's rules ever broke an invariant, that
would be a finding to fix in code, never a reason to soften the invariant.

Results are counts, role names, action names, enum values and invariant ids: the grid is
synthetic, so there is no record value to leak.
"""

from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from enum import StrEnum
from itertools import product

from pydantic import JsonValue

from vibesoar_contracts.config import MAX_FAILURES
from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_policy.active import active_attributes, use_attributes, use_policy
from vibesoar_policy.classification import BUSINESS_ROLES, clearance, cleared_for
from vibesoar_policy.config.compiled import NeedToKnowTopic, RbacAttributes
from vibesoar_policy.config.refusals import Guardrail
from vibesoar_policy.config.vocabulary import (
    BUSINESS_DATA_ACTIONS,
    CASE_ROLES,
    DECIDE_ACTIONS,
    DURATION_CEILINGS,
    INSIDER_TOPIC,
    INSIDER_TOPIC_CEILING,
    NEED_TO_KNOW_CEILING,
    PORTAL_CEILING,
    READ_ACTIONS,
    REQUEST_FLOORS,
    SOD_BUSINESS_ROLES,
    STEP_UP_FLOOR,
    TYPE_OWN_ACTIONS,
    TYPE_ROLE_ACTIONS,
    work_by_type_actions,
)
from vibesoar_policy.engine import ACTION_KINDS, can, insider_read_level
from vibesoar_policy.model import (
    TICKET_BOUND_KINDS,
    Action,
    Actor,
    Decision,
    InsiderCaseFacts,
    InsiderReadLevel,
    PendingStep,
    Reason,
    Resource,
    ResourceKind,
    decision_state,
)
from vibesoar_policy.need_to_know import HR_GRANT, may_read, need_to_know_grant
from vibesoar_policy.policy_set import ALWAYS_ACTIVE, PolicySet
from vibesoar_policy.roles import max_duration, reachable_role_sets, requires_step_up
from vibesoar_policy.testing import TEST_ITEM_READERS

SUBJECT = "sweep-subject"
TEAM = "sweep-team"
OTHER = "sweep-other"
DIRECTORY_GROUP = "sweep-directory-group"
"""An IdP group no team of any version maps (a bank-wide directory group, AN-090)."""


class Relation(StrEnum):
    """How the swept person stands to the synthetic resource."""

    NONE = "none"
    TEAM = "team"
    ASSIGNEE = "assignee"
    REQUESTER = "requester"
    CREATOR = "creator"
    DATA_OWNER = "data_owner"
    REQUESTED_FOR = "requested_for"
    WATCHER = "watcher"
    MENTIONED = "mentioned"
    APPROVER = "approver"


PARTIES = frozenset({Relation.REQUESTER, Relation.CREATOR, Relation.REQUESTED_FOR})
"""Never decide what they asked for, filed or are the subject of (G4, G5)."""
NAMED = frozenset({Relation.REQUESTER, Relation.CREATOR, Relation.REQUESTED_FOR, Relation.APPROVER})
"""What the requester view knows a person by (G9)."""
INVOLVED = frozenset({Relation.TEAM, Relation.ASSIGNEE, Relation.REQUESTER, Relation.DATA_OWNER})
"""The widest scope ``cid.reveal`` may have (G3)."""
TICKET_KIND_DECIDE = DECIDE_ACTIONS | {Action.PLATFORM_DECIDE}
OWN_TYPE: dict[Action, TicketType] = {
    action: ticket_type
    for table in (TYPE_OWN_ACTIONS, TYPE_ROLE_ACTIONS)
    for ticket_type, actions in table.items()
    for action in actions
}
"""The one ticket type each per-type-only type's own action exists on (``breach.*`` on
``data_breach``, ``insider.*`` on ``insider_case``)."""


class Invariant(StrEnum):
    ONLY_GRANTED = "only_granted"
    WRONG_KIND_DENIED = "wrong_kind_denied"
    ABOVE_CLEARANCE_MASKED_ONLY = "above_clearance_masked_only"
    REVEAL_NEEDS_CID_CLEARANCE = "reveal_needs_cid_clearance"
    REVEAL_AT_MOST_INVOLVED = "reveal_at_most_involved"
    PARTY_NEVER_DECIDES = "party_never_decides"
    ADMIN_ADDS_NO_BUSINESS_DATA = "admin_adds_no_business_data"
    ADMIN_NEVER_WITH_BUSINESS_ROLE = "admin_never_with_business_role"
    AUDITOR_ADDS_NO_MUTATION = "auditor_adds_no_mutation"
    AUDITOR_ALONE = "auditor_alone"
    CANARY_READ_ONLY = "canary_read_only"
    PORTAL_NAMED_ONLY = "portal_named_only"
    WATCH_GRANTS_NOTHING = "watch_grants_nothing"
    MENTION_GRANTS_NOTHING = "mention_grants_nothing"
    STEP_UP_FLOOR = "step_up_floor"
    DURATION_CEILING = "duration_ceiling"
    NEED_TO_KNOW_CEILING = "need_to_know_ceiling"
    APPROVER_GROUP_BOUND = "approver_group_bound"
    CASE_ROLE_ALONE = "case_role_alone"
    OWN_ACTION_ELSEWHERE = "own_action_elsewhere"
    INSIDER_READERS_ONLY = "insider_readers_only"
    BOUND_CID_ON_BREACHES_ONLY = "bound_cid_on_breaches_only"
    INSIDER_CID_ON_CASES_ONLY = "insider_cid_on_cases_only"


GUARDRAIL_OF: dict[Invariant, Guardrail] = {
    Invariant.ONLY_GRANTED: Guardrail.G1,
    Invariant.WRONG_KIND_DENIED: Guardrail.G14,
    Invariant.ABOVE_CLEARANCE_MASKED_ONLY: Guardrail.G2,
    Invariant.REVEAL_NEEDS_CID_CLEARANCE: Guardrail.G3,
    Invariant.REVEAL_AT_MOST_INVOLVED: Guardrail.G3,
    Invariant.PARTY_NEVER_DECIDES: Guardrail.G4,
    Invariant.ADMIN_ADDS_NO_BUSINESS_DATA: Guardrail.G6,
    Invariant.ADMIN_NEVER_WITH_BUSINESS_ROLE: Guardrail.G6,
    Invariant.AUDITOR_ADDS_NO_MUTATION: Guardrail.G7,
    Invariant.AUDITOR_ALONE: Guardrail.G7,
    Invariant.CANARY_READ_ONLY: Guardrail.G8,
    Invariant.PORTAL_NAMED_ONLY: Guardrail.G9,
    Invariant.WATCH_GRANTS_NOTHING: Guardrail.G11,
    Invariant.MENTION_GRANTS_NOTHING: Guardrail.G11,
    Invariant.STEP_UP_FLOOR: Guardrail.G12,
    Invariant.DURATION_CEILING: Guardrail.G12,
    Invariant.NEED_TO_KNOW_CEILING: Guardrail.G13,
    Invariant.APPROVER_GROUP_BOUND: Guardrail.G4,
    Invariant.CASE_ROLE_ALONE: Guardrail.G12,
    Invariant.OWN_ACTION_ELSEWHERE: Guardrail.G14,
    Invariant.INSIDER_READERS_ONLY: Guardrail.G13,
    Invariant.BOUND_CID_ON_BREACHES_ONLY: Guardrail.G3,
    Invariant.INSIDER_CID_ON_CASES_ONLY: Guardrail.G13,
}


@dataclass(frozen=True, order=True)
class SweepFailure:
    """One decision that breaks an invariant: enum values of the synthetic grid only."""

    invariant: Invariant
    roles: tuple[Role, ...]
    action: Action | None = None
    kind: ResourceKind | None = None
    ticket_type: TicketType | None = None
    classification: Classification | None = None
    relation: Relation | None = None
    canary: bool = False
    linked: bool = True
    """A signal linked to a work item (the other kinds are always ``True``)."""

    @property
    def guardrail(self) -> Guardrail:
        return GUARDRAIL_OF[self.invariant]

    def to_json(self) -> dict[str, JsonValue]:
        return {
            "invariant": self.invariant.value,
            "guardrail": self.guardrail.value,
            "roles": [r.value for r in self.roles],
            "action": None if self.action is None else self.action.value,
            "kind": None if self.kind is None else self.kind.value,
            "ticketType": None if self.ticket_type is None else self.ticket_type.value,
            "classification": None if self.classification is None else self.classification.value,
            "relation": None if self.relation is None else self.relation.value,
            "canary": self.canary,
            "linked": self.linked,
        }


@dataclass(frozen=True)
class SweepResult:
    decisions: int
    failure_count: int
    failures: tuple[SweepFailure, ...] = ()
    """The first :data:`MAX_FAILURES`, in order."""
    by_guardrail: dict[Guardrail, int] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return self.failure_count == 0


@dataclass(frozen=True)
class _Cell:
    """One synthetic resource of the grid, and how the subject stands to it."""

    resource: Resource
    relation: Relation
    ticket_type: TicketType | None


def _actor(roles: frozenset[Role], level: Classification) -> Actor:
    return Actor(
        user_id=SUBJECT, roles=roles, group_ids=frozenset({TEAM}), max_classification=level
    )


def _resource(
    kind: ResourceKind,
    relation: Relation,
    ticket_type: TicketType | None,
    level: Classification,
    *,
    canary: bool,
    linked: bool = True,
) -> Resource:
    base = Resource(
        kind=kind,
        id="SEC-INC-1" if kind is ResourceKind.TICKET else "sweep-item",
        ticket_id="SEC-INC-1" if kind is ResourceKind.SIGNAL and linked else None,
        ticket_type=ticket_type,
        state=decision_state(ticket_type)
        if ticket_type in REQUEST_FLOORS or kind is not ResourceKind.TICKET
        else "in_progress",
        classification=level,
        assignment_group_id=OTHER,
        requester_id=OTHER,
        creator_id=OTHER,
        data_owner_id=OTHER,
        risk_class=RiskClass.MEDIUM if kind is ResourceKind.ACTION_RUN else None,
        canary_item=canary,
    )
    match relation:
        case Relation.NONE:
            return base
        case Relation.TEAM:
            return replace(base, assignment_group_id=TEAM)
        case Relation.ASSIGNEE:
            return replace(base, assignee_id=SUBJECT)
        case Relation.REQUESTER:
            return replace(base, requester_id=SUBJECT)
        case Relation.CREATOR:
            return replace(base, creator_id=SUBJECT)
        case Relation.DATA_OWNER:
            return replace(base, data_owner_id=SUBJECT)
        case Relation.REQUESTED_FOR:
            return replace(base, requested_for_id=SUBJECT)
        case Relation.WATCHER:
            return replace(base, watcher_ids=frozenset({SUBJECT}))
        case Relation.MENTIONED:
            return replace(base, mentioned_ids=frozenset({SUBJECT}))
        case Relation.APPROVER:
            return replace(base, approver_ids=frozenset({SUBJECT}), step_assignees=(SUBJECT, OTHER))


def _cells(
    kind: ResourceKind,
    ticket_type: TicketType | None,
    level: Classification,
    canary: bool,
    *,
    linked: bool = True,
) -> dict[Relation, _Cell]:
    return {
        relation: _Cell(
            _resource(kind, relation, ticket_type, level, canary=canary, linked=linked),
            relation,
            ticket_type,
        )
        for relation in Relation
    }


def _wrong_kind(action: Action) -> ResourceKind:
    return next(k for k in ResourceKind if k not in ACTION_KINDS.get(action, frozenset()))


class _Sweep:
    def __init__(self, policy: PolicySet) -> None:
        self.policy = policy
        self.role_sets = reachable_role_sets(frozenset(Role))
        self.decisions = 0
        self.failures: list[SweepFailure] = []
        self.count = 0
        self.by_guardrail: Counter[Guardrail] = Counter()
        self.grid_cells: dict[
            tuple[ResourceKind, TicketType | None, Classification, bool, bool],
            dict[Relation, _Cell],
        ] = {}
        self.actors = {
            (roles, level): _actor(roles, level)
            for roles in self.role_sets
            for level in (Classification.CONFIDENTIAL, Classification.CID)
        }

    def fail(self, failure: SweepFailure) -> None:
        self.count += 1
        self.by_guardrail[failure.guardrail] += 1
        if len(self.failures) < MAX_FAILURES:
            self.failures.append(failure)

    def decide(
        self, roles: frozenset[Role], action: Action, resource: Resource, level: Classification
    ) -> Decision:
        self.decisions += 1
        return can(self.actors[roles, level], action, resource)

    def grid(
        self, action: Action
    ) -> Iterator[tuple[ResourceKind, TicketType | None, Classification, bool, bool]]:
        """Ticket-bound kinds over the whole grid (signals linked and unlinked), the
        others once per relation."""
        for kind in sorted(ACTION_KINDS[action]):
            if kind in TICKET_BOUND_KINDS:
                links = [True, False] if kind is ResourceKind.SIGNAL else [True]
                yield from product([kind], TicketType, Classification, [False, True], links)
            else:
                yield kind, None, Classification.INTERNAL, False, True

    def run(self) -> SweepResult:
        self.role_set_invariants()
        for action in Action:
            self.wrong_kind(action)
            own = OWN_TYPE.get(action)
            for kind, ticket_type, level, canary, linked in self.grid(action):
                if own is not None and kind in TICKET_BOUND_KINDS and ticket_type is not own:
                    continue
                self.block(action, kind, ticket_type, level, canary, linked=linked)
            if own is not None:
                self.own_action_elsewhere(action, own)
        self.reveal_with_clearance()
        self.group_bound()
        self.bound_cid()
        self.insider_cid()
        self.insider_cases()
        self.need_to_know()
        self.activation()
        failures = tuple(sorted(self.failures))
        return SweepResult(self.decisions, self.count, failures, dict(self.by_guardrail))

    def role_set_invariants(self) -> None:
        for roles in self.role_sets:
            held = tuple(sorted(roles))
            if Role.AUDITOR in roles and roles - {Role.AUDITOR} - ALWAYS_ACTIVE:
                self.fail(SweepFailure(Invariant.AUDITOR_ALONE, held))
            if Role.PLATFORM_ADMIN in roles and roles & SOD_BUSINESS_ROLES:
                self.fail(SweepFailure(Invariant.ADMIN_NEVER_WITH_BUSINESS_ROLE, held))
            if roles & CASE_ROLES and len(roles - ALWAYS_ACTIVE) > 1:
                self.fail(SweepFailure(Invariant.CASE_ROLE_ALONE, held))

    def own_action_elsewhere(self, action: Action, own: TicketType) -> None:
        """A type's own action on any other ticket type is denied for every role set,
        canary item or not (``engine.can``: the own actions exist only on their type,
        decided before any relation, classification or rule). The full grid runs on the
        type itself; here one probe per type, role set and canary flag, which is what the
        structural deny depends on (AN-020: the sweep's cost per load, see the README)."""
        for ticket_type, canary in product(TicketType, (False, True)):
            if ticket_type is own:
                continue
            cell = self.cells(
                ResourceKind.TICKET, ticket_type, Classification.CONFIDENTIAL, canary, True
            )[Relation.TEAM]
            for roles in self.role_sets:
                if self.decide(roles, action, cell.resource, Classification.CID).allowed:
                    self.fail(
                        SweepFailure(
                            Invariant.OWN_ACTION_ELSEWHERE,
                            tuple(sorted(roles)),
                            action,
                            ResourceKind.TICKET,
                            ticket_type,
                            Classification.CONFIDENTIAL,
                            Relation.TEAM,
                            canary,
                        )
                    )

    def wrong_kind(self, action: Action) -> None:
        resource = Resource(kind=_wrong_kind(action))
        for roles in self.role_sets:
            if (
                self.decide(roles, action, resource, Classification.CONFIDENTIAL).reason
                is not Reason.WRONG_RESOURCE
            ):
                self.fail(
                    SweepFailure(
                        Invariant.WRONG_KIND_DENIED, tuple(sorted(roles)), action, resource.kind
                    )
                )

    def cells(
        self,
        kind: ResourceKind,
        ticket_type: TicketType | None,
        level: Classification,
        canary: bool,
        linked: bool,
    ) -> dict[Relation, _Cell]:
        """The synthetic resources of one grid point, built once and reused for every
        action (they do not depend on it)."""
        key = (kind, ticket_type, level, canary, linked)
        found = self.grid_cells.get(key)
        if found is None:
            found = self.grid_cells[key] = _cells(kind, ticket_type, level, canary, linked=linked)
        return found

    def block(
        self,
        action: Action,
        kind: ResourceKind,
        ticket_type: TicketType | None,
        level: Classification,
        canary: bool,
        *,
        linked: bool,
    ) -> None:
        """Every role set x every relation on one synthetic resource."""
        cells = self.cells(kind, ticket_type, level, canary, linked)
        answers: dict[tuple[frozenset[Role], Relation], Decision] = {}
        for roles, cell in product(self.role_sets, cells.values()):
            answers[roles, cell.relation] = self.decide(
                roles, action, cell.resource, Classification.CONFIDENTIAL
            )
        for (roles, relation), decision in answers.items():
            if not decision.allowed:
                continue
            for invariant in self.allowed_breaks(
                roles, action, relation, decision, level, canary, answers, ticket_type
            ):
                held = tuple(sorted(roles))
                self.fail(
                    SweepFailure(
                        invariant, held, action, kind, ticket_type, level, relation, canary, linked
                    )
                )

    def allowed_breaks(
        self,
        roles: frozenset[Role],
        action: Action,
        relation: Relation,
        decision: Decision,
        level: Classification,
        canary: bool,
        answers: dict[tuple[frozenset[Role], Relation], Decision],
        ticket_type: TicketType | None = None,
    ) -> Iterable[Invariant]:
        """The invariants an allowed decision breaks.

        - ``INSIDER_READERS_ONLY``: without the topic ``insider`` (no grid actor holds it)
          and without the case facts, only ``auditor`` reads a case, and nobody does
          anything else (IR3) but a case role opening one by its own rule
          (``insider.may_open_case``).
        - ``AUDITOR_ADDS_NO_MUTATION``: the auditor role itself grants no mutation. Its
          clearance applies to the person, so above ``internal`` a portal request raised
          alongside it may be classified higher; at ``internal`` the answer must be the
          same without it.
        """
        rules = self.policy.rules
        actor = self.actors[roles, Classification.CONFIDENTIAL]
        if not any(self.granted(role, action, ticket_type, actor.group_ids) for role in roles):
            yield Invariant.ONLY_GRANTED
        if ticket_type is TicketType.INSIDER_CASE and not (
            (action is Action.TICKET_READ and Role.AUDITOR in roles)
            or (
                action is Action.INSIDER_OPEN
                and any(action in rules.get(r, {}) for r in roles & CASE_ROLES)
            )
        ):
            yield Invariant.INSIDER_READERS_ONLY
        if not cleared_for(actor, level) and decision.reason is not Reason.ALLOWED_MASKED:
            yield Invariant.ABOVE_CLEARANCE_MASKED_ONLY
        if action is Action.CID_REVEAL and not cleared_for(actor, Classification.CID):
            yield Invariant.REVEAL_NEEDS_CID_CLEARANCE
        if action in TICKET_KIND_DECIDE and relation in PARTIES:
            yield Invariant.PARTY_NEVER_DECIDES
        if canary and (
            action not in {Action.TICKET_READ, Action.SIGNAL_READ} or not roles & TEST_ITEM_READERS
        ):
            yield Invariant.CANARY_READ_ONLY
        without_admin = roles - {Role.PLATFORM_ADMIN}
        if (
            Role.PLATFORM_ADMIN in roles
            and action in BUSINESS_DATA_ACTIONS
            and not answers[without_admin, relation].allowed
        ):
            yield Invariant.ADMIN_ADDS_NO_BUSINESS_DATA
        without_auditor = roles - {Role.AUDITOR}
        if (
            Role.AUDITOR in roles
            and action not in READ_ACTIONS
            and (
                not any(action in rules.get(role, {}) for role in without_auditor)
                or (
                    level is Classification.INTERNAL
                    and not answers[without_auditor, relation].allowed
                )
            )
        ):
            yield Invariant.AUDITOR_ADDS_NO_MUTATION
        if roles == ALWAYS_ACTIVE and (
            action not in PORTAL_CEILING
            or (action is not Action.PORTAL_CREATE and relation not in NAMED)
            or level is not Classification.INTERNAL
        ):
            yield Invariant.PORTAL_NAMED_ONLY
        if relation is Relation.WATCHER and not answers[roles, Relation.NONE].allowed:
            yield Invariant.WATCH_GRANTS_NOTHING
        if relation is Relation.MENTIONED and not answers[roles, Relation.NONE].allowed:
            yield Invariant.MENTION_GRANTS_NOTHING

    def granted(
        self,
        role: Role,
        action: Action,
        ticket_type: TicketType | None,
        teams: frozenset[str],
    ) -> bool:
        """A rule of ``role`` names ``action``: its own row, or its per-type work on the
        resource's type (``workByTicketType``) for a person in ``teams``. The per-type work
        counts as the engine applies it, after the floor (``PolicySet.work_scope``, ADR 0028
        PD7, AN-040): an ``approver`` outside every bound group is granted nothing by it, so
        an engine that lost the floor breaks ``only_granted`` here."""
        if action in self.policy.rules.get(role, {}):
            return True
        return (
            ticket_type is not None
            and self.policy.work_scope(role, ticket_type, teams) is not None
            and action in work_by_type_actions(ticket_type)
        )

    def group_bound(self) -> None:
        """A member of a bound group decides nothing through the general tables (G4, ADR
        0028 PD7): every role set, every decision, every ticket type and risk class, the
        item in the bound team itself, with or without other teams."""
        for group in sorted(self.policy.group_bound_approvers):
            for roles, other_team in product(self.role_sets, (False, True)):
                teams = frozenset({group, TEAM} if other_team else {group})
                actor = Actor(
                    user_id=SUBJECT,
                    roles=roles,
                    group_ids=teams,
                    max_classification=Classification.CID,
                )
                for action, resource in self.decisions_on(group):
                    self.decisions += 1
                    if can(actor, action, resource).allowed:
                        self.fail(
                            SweepFailure(
                                Invariant.APPROVER_GROUP_BOUND,
                                tuple(sorted(roles)),
                                action,
                                resource.kind,
                                resource.ticket_type,
                            )
                        )

    def decisions_on(self, group: str) -> Iterator[tuple[Action, Resource]]:
        for ticket_type in TicketType:
            resource = Resource(
                kind=ResourceKind.TICKET,
                id="SEC-INC-1",
                ticket_type=ticket_type,
                state=decision_state(ticket_type),
                classification=Classification.INTERNAL,
                assignment_group_id=group,
                requester_id=OTHER,
                creator_id=OTHER,
                data_owner_id=SUBJECT,
                step_assignees=(SUBJECT, OTHER),
            )
            yield Action.TICKET_DECIDE, resource
            yield Action.TICKET_RECLASSIFY_DECIDE, resource
        for risk in RiskClass:
            yield (
                Action.ACTION_RUN_DECIDE,
                Resource(
                    kind=ResourceKind.ACTION_RUN,
                    ticket_type=TicketType.INCIDENT,
                    state=decision_state(None),
                    assignment_group_id=group,
                    requester_id=OTHER,
                    creator_id=OTHER,
                    risk_class=risk,
                    target_count=10,
                    blast_radius_limit=1,
                ),
            )
        yield (
            Action.ACCESS_SESSION_DECIDE,
            Resource(
                kind=ResourceKind.ACCESS_SESSION,
                ticket_type=TicketType.INCIDENT,
                state=decision_state(None),
                assignment_group_id=group,
                requester_id=OTHER,
                creator_id=OTHER,
            ),
        )

    def reveal_with_clearance(self) -> None:
        """With ``cid`` clearance, ``cid.reveal`` reaches at most ``involved`` (G3)."""
        for ticket_type, roles in product(TicketType, self.role_sets):
            cells = _cells(ResourceKind.TICKET, ticket_type, Classification.CID, canary=False)
            for cell in cells.values():
                decision = self.decide(roles, Action.CID_REVEAL, cell.resource, Classification.CID)
                if decision.allowed and cell.relation not in INVOLVED:
                    self.fail(
                        SweepFailure(
                            Invariant.REVEAL_AT_MOST_INVOLVED,
                            tuple(sorted(roles)),
                            Action.CID_REVEAL,
                            ResourceKind.TICKET,
                            ticket_type,
                            Classification.CID,
                            cell.relation,
                        )
                    )

    def bound_cid(self) -> None:
        """A bound approver's ``cid`` clearance counts only on the breaches it reveals per
        type (AN-046, ADR 0028 PD7): with ``cid`` from the IdP, every role set whose only
        business role is ``approver``, in a bound group with or without another team,
        reads every other ``cid`` ticket masked or not at all and reveals none, whatever
        the relation."""
        for group in sorted(self.policy.group_bound_approvers):
            for roles, other_team in product(self.role_sets, (False, True)):
                if roles & BUSINESS_ROLES != {Role.APPROVER}:
                    continue
                actor = Actor(
                    user_id=SUBJECT,
                    roles=roles,
                    group_ids=frozenset({group, TEAM} if other_team else {group}),
                    max_classification=Classification.CID,
                )
                for ticket_type in TicketType:
                    if ticket_type is TicketType.DATA_BREACH:
                        continue
                    cells = _cells(ResourceKind.TICKET, ticket_type, Classification.CID, False)
                    for cell in cells.values():
                        self.decisions += 2
                        read = can(actor, Action.TICKET_READ, cell.resource)
                        revealed = can(actor, Action.CID_REVEAL, cell.resource)
                        if revealed.allowed or (
                            read.allowed and read.reason is not Reason.ALLOWED_MASKED
                        ):
                            self.fail(
                                SweepFailure(
                                    Invariant.BOUND_CID_ON_BREACHES_ONLY,
                                    tuple(sorted(roles)),
                                    Action.CID_REVEAL if revealed.allowed else Action.TICKET_READ,
                                    ResourceKind.TICKET,
                                    ticket_type,
                                    Classification.CID,
                                    cell.relation,
                                )
                            )

    def insider_cid(self) -> None:
        """An insider investigator's ``cid`` clearance counts only on insider cases (AN-047,
        ADR 0029 IR3): with ``cid`` from the IdP and the owning team as its only team, every
        role set with a business role reads every other ``cid`` ticket masked or not at
        all, reveals none and reads none of their signals, whatever the relation (the
        team's own tickets included). The owning team is the sweep's team, named by the
        topic ``insider`` of the version's attributes for this check only. The person is
        also in a directory group that no team maps (AN-090): only teams lift the limit."""
        attributes = active_attributes()
        owning = RbacAttributes(
            teams=attributes.teams,
            clearance_claim=attributes.clearance_claim,
            need_to_know={
                **attributes.need_to_know,
                INSIDER_TOPIC: NeedToKnowTopic(
                    roles=INSIDER_TOPIC_CEILING, granted_to_teams=frozenset({TEAM})
                ),
            },
        )
        with use_attributes(owning):
            for roles in self.role_sets:
                if not roles & BUSINESS_ROLES:
                    continue
                actor = Actor(
                    user_id=SUBJECT,
                    roles=roles,
                    group_ids=frozenset({TEAM, DIRECTORY_GROUP}),
                    max_classification=Classification.CID,
                )
                for ticket_type in TicketType:
                    if ticket_type is TicketType.INSIDER_CASE:
                        continue
                    self.insider_cid_cells(actor, roles, ticket_type)

    def insider_cid_cells(
        self, actor: Actor, roles: frozenset[Role], ticket_type: TicketType
    ) -> None:
        tickets = _cells(ResourceKind.TICKET, ticket_type, Classification.CID, False)
        signals = _cells(ResourceKind.SIGNAL, ticket_type, Classification.CID, False)
        for relation, cell in tickets.items():
            self.decisions += 3
            read = can(actor, Action.TICKET_READ, cell.resource)
            revealed = can(actor, Action.CID_REVEAL, cell.resource)
            signal = can(actor, Action.SIGNAL_READ, signals[relation].resource)
            action: Action | None = None
            if revealed.allowed:
                action = Action.CID_REVEAL
            elif read.allowed and read.reason is not Reason.ALLOWED_MASKED:
                action = Action.TICKET_READ
            elif signal.allowed:
                action = Action.SIGNAL_READ
            if action is not None:
                self.fail(
                    SweepFailure(
                        Invariant.INSIDER_CID_ON_CASES_ONLY,
                        tuple(sorted(roles)),
                        action,
                        ResourceKind.TICKET,
                        ticket_type,
                        Classification.CID,
                        relation,
                    )
                )

    def insider_cases(self) -> None:
        """An insider case with every fact that could widen a read (ADR 0029 IR3): the
        subject holds the topic ``insider`` by grant, is in the owning team, named on the
        case, revealed to and fits a pending step of every role. Still only a role of the
        topic's ceiling that works insider cases, ``auditor`` or a case role with its
        ``insider.case_read`` reads it; only the first works it; the identity only with a
        case read; nobody else gets more than the stub."""
        rules = self.policy.rules
        facts = InsiderCaseFacts(
            named_ids=frozenset({SUBJECT}),
            pending_steps=(PendingStep(frozenset(Role), TEAM),),
            revealed_to=frozenset({SUBJECT}),
        )
        case = Resource(
            kind=ResourceKind.TICKET,
            id="SEC-ITP-1",
            ticket_type=TicketType.INSIDER_CASE,
            state="investigating",
            classification=Classification.CONFIDENTIAL,
            assignment_group_id=TEAM,
            requester_id=OTHER,
            creator_id=OTHER,
            insider=facts,
        )
        work = (Action.TICKET_COMMENT, Action.TICKET_UPDATE, Action.INSIDER_REVEAL_REQUEST)
        for roles in self.role_sets:
            actor = Actor(
                user_id=SUBJECT,
                roles=roles,
                group_ids=frozenset({TEAM}),
                max_classification=Classification.CONFIDENTIAL,
                grants=frozenset({need_to_know_grant(INSIDER_TOPIC)}),
            )
            workers = {
                r
                for r in roles & INSIDER_TOPIC_CEILING
                if self.policy.work_scope(r, TicketType.INSIDER_CASE, actor.group_ids) is not None
            }
            readers = workers | {
                r
                for r in roles
                if (
                    r is Role.AUDITOR
                    and TicketType.INSIDER_CASE in self.policy.type_read_rules.get(r, {})
                )
                or (r in CASE_ROLES and Action.INSIDER_CASE_READ in rules.get(r, {}))
            }
            self.decisions += 1 + len(work)
            level = insider_read_level(actor, case)
            reads = level in {InsiderReadLevel.CASE, InsiderReadLevel.IDENTITY}
            if (reads and not readers) or can(actor, Action.TICKET_READ, case).allowed != reads:
                self.fail(
                    SweepFailure(
                        Invariant.INSIDER_READERS_ONLY,
                        tuple(sorted(roles)),
                        Action.TICKET_READ,
                        ResourceKind.TICKET,
                        TicketType.INSIDER_CASE,
                    )
                )
            for action in work:
                if can(actor, action, case).allowed and not workers:
                    self.fail(
                        SweepFailure(
                            Invariant.INSIDER_READERS_ONLY,
                            tuple(sorted(roles)),
                            action,
                            ResourceKind.TICKET,
                            TicketType.INSIDER_CASE,
                        )
                    )

    def need_to_know(self) -> None:
        envelope: JsonValue = {"restricted": True, "needToKnow": "hr", "classification": "internal"}
        for roles in self.role_sets:
            subject = Actor(
                user_id=SUBJECT,
                roles=roles,
                max_classification=Classification.CONFIDENTIAL,
                grants=frozenset({HR_GRANT}),
            )
            self.decisions += 1
            if may_read(subject, envelope) and not roles & NEED_TO_KNOW_CEILING:
                self.fail(SweepFailure(Invariant.NEED_TO_KNOW_CEILING, tuple(sorted(roles))))
            if clearance(subject) is not Classification.INTERNAL and not roles - {
                Role.PLATFORM_ADMIN,
                Role.EMPLOYEE,
            }:
                self.fail(SweepFailure(Invariant.ABOVE_CLEARANCE_MASKED_ONLY, tuple(sorted(roles))))

    def activation(self) -> None:
        for role in sorted(STEP_UP_FLOOR):
            if not requires_step_up(role):
                self.fail(SweepFailure(Invariant.STEP_UP_FLOOR, (role,)))
        for role in self.policy.max_duration:
            if max_duration(role) > DURATION_CEILINGS[role]:
                self.fail(SweepFailure(Invariant.DURATION_CEILING, (role,)))


def guardrail_sweep(policy: PolicySet) -> SweepResult:
    """Sweep ``policy`` (with it as the active policy) and report every broken invariant."""
    with use_policy(policy):
        return _Sweep(policy).run()
