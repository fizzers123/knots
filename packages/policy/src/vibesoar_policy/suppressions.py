"""The SOC's suppressions as pure functions (FT-030, ADR 0025 S2, S3, S5).

No database, no clock of its own: every caller passes the facts and ``now``.

- :func:`match`: the one place a signal meets the active suppressions, called from both
  paths where signals become work items (the signal intake's correlator and the VS-020
  poll). The floors in code are checked **again per signal**, so an existing suppression
  can never match a signal it was never allowed to hide (SG1, SG2, SG6, SG7), and expiry
  is compared with the caller's clock, never with a cache's age. Without loaded
  guardrails nothing matches (fail visible, S1).
- :func:`check_request`: every guardrail of a request, each with its reason code.
- :func:`approval_steps`, :func:`may_decide`, :func:`missing_step`: four-eyes (SG9, SG10;
  Q2: the peer step is an L2 analyst or a SOC lead, the SOC lead step where the
  guardrails require it, never more approvers than those).
- :func:`check_renewal`: the renewal window and the number of renewals.
- :func:`outside_guardrails`: why an existing suppression no longer fits the guardrails
  (a promoted narrowing suspends it, a resume refuses it; ADR 0025 S1, S4).
- :func:`is_true_positive`, :func:`volume_review_due`: two triggers of a review (S4, Q3).

Refusals are :class:`SuppressionRefusalReason` codes only, never a value of the request.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from vibesoar_contracts.enums import Capability, Classification, EntityKind, Role, TicketType
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    MIN_TITLE_PREFIX_LENGTH,
    WIDTH_ORDER,
    SuppressionApprovalStep,
    SuppressionOutcome,
    SuppressionRefusalReason,
    SuppressionScope,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_policy.config.detection.compiled import (
    RoleWidth,
    StandingRule,
    StandingTable,
    SuppressionGuardrails,
)
from vibesoar_policy.config.detection.vocabulary import (
    CEILING_MAX_DAYS,
    CREATOR_ROLES,
    NEVER_CREATE_OR_APPROVE,
    NEVER_KINDS,
    NEVER_SOURCES,
    NEVER_SUPPRESSED,
    PEER_ROLES,
    SUPPRESSIBLE_KINDS,
)

R = SuppressionRefusalReason
Step = SuppressionApprovalStep

CREATING_TYPES = frozenset({TicketType.INCIDENT, TicketType.THREAT_HUNT, TicketType.PROBLEM})
CREATING_CAPABILITIES = frozenset({Capability.DETECTION, Capability.UEBA})
KNOWN_ENTITY_KINDS = frozenset(k.value for k in EntityKind)
CODE_CEILING = timedelta(days=CEILING_MAX_DAYS)


@dataclass(frozen=True)
class MatchSignal:
    """What matching reads of a signal or an alert (after the intake's normalisation)."""

    source_id: str
    kind: SignalKind
    severity: SignalSeverity
    title: str
    classification: Classification
    entity_ids: tuple[str, ...]
    """Canonical ids, resolved through ``entity_aliases`` read-only (``_canonical``)."""
    category: str | None = None
    rule_id: str | None = None
    testing: bool = False


@dataclass(frozen=True)
class HostService:
    """The inventory service of a host the signal names, and its tier."""

    service_id: str
    tier: ServiceCriticality


@dataclass(frozen=True)
class ActiveSuppression:
    """One suppression as the matching cache holds it."""

    id: str
    revision: int
    state: SuppressionState
    scope: SuppressionScope
    outcome: SuppressionOutcome
    starts_at: datetime | None
    expires_at: datetime

    def in_force(self, now: datetime) -> bool:
        """Active, started and not yet expired, against the caller's clock (S2)."""
        return (
            self.state is SuppressionState.ACTIVE
            and self.starts_at is not None
            and self.starts_at <= now < self.expires_at
        )


@dataclass(frozen=True)
class SuppressionMatch:
    suppression_id: str
    revision: int
    outcome: SuppressionOutcome
    canary: bool = False
    """SG3: a canary always gets its item; the caller records ``canary_not_suppressed``."""


def never_suppressed(signal: MatchSignal, hosts: Mapping[str, HostService]) -> bool:
    """The floors of every operational suppression, on the signal itself (SG1, SG2, SG6,
    SG7): whatever a suppression's scope says, these signals always reach a person."""
    return (
        signal.severity in NEVER_SUPPRESSED
        or signal.kind not in SUPPRESSIBLE_KINDS
        or signal.source_id in NEVER_SOURCES
        or signal.classification is Classification.CID
        or any(hosts[e].tier is ServiceCriticality.TIER0 for e in signal.entity_ids if e in hosts)
    )


def plain_casefold(text: str) -> str:
    return " ".join(text.split()).casefold()


def scope_matches(
    scope: SuppressionScope, signal: MatchSignal, hosts: Mapping[str, HostService]
) -> bool:
    """Every part of the scope must match (S2). A scope without a detection key matches
    nothing (SG11)."""
    if scope.source_id != signal.source_id or signal.kind not in scope.kinds:
        return False
    if signal.severity not in scope.severities:
        return False
    key = scope.detection
    if key.empty:
        return False
    if key.category is not None and signal.category != key.category:
        return False
    title = plain_casefold(signal.title)
    if key.title is not None and title != plain_casefold(key.title):
        return False
    if key.title_prefix is not None and not title.startswith(plain_casefold(key.title_prefix)):
        return False
    if key.rule_id is not None and signal.rule_id != key.rule_id:
        return False
    if scope.entities:
        return not set(scope.entities).isdisjoint(signal.entity_ids)
    if scope.service_id is not None:
        return any(hosts[e].service_id == scope.service_id for e in signal.entity_ids if e in hosts)
    return True


def match(
    signal: MatchSignal,
    active: Sequence[ActiveSuppression],
    guardrails: SuppressionGuardrails | None,
    now: datetime,
    hosts: Mapping[str, HostService] | None = None,
) -> SuppressionMatch | None:
    """The first suppression (by id) in force at ``now`` whose scope matches, within the
    guardrails in force, or ``None``. ``guardrails`` ``None``: no ``detection`` version is
    loaded, and signals flow as if no suppression existed (fail visible, S1)."""
    if guardrails is None:
        return None
    known = hosts or {}
    if never_suppressed(signal, known):
        return None
    for suppression in sorted(active, key=lambda s: _number(s.id)):
        if not suppression.in_force(now):
            continue
        if not guardrails.allows_severity(suppression.outcome, signal.severity):
            continue
        if scope_matches(suppression.scope, signal, known):
            return SuppressionMatch(
                suppression.id, suppression.revision, suppression.outcome, canary=signal.testing
            )
    return None


def _number(suppression_id: str) -> int:
    _, _, number = suppression_id.partition("-")
    return int(number) if number.isdigit() else 0


@dataclass(frozen=True)
class CreatingTicket:
    """The facts of the creating ticket the caller read (SG12)."""

    id: str
    type: TicketType
    capability: Capability | None
    """The capability of its assignment group."""
    classification: Classification
    may_update: bool
    """``ticket.update`` with scope ``work`` for the creator."""
    closed: bool = False


@dataclass(frozen=True)
class Requester:
    user_id: str
    roles: frozenset[Role]

    @property
    def own_entity(self) -> str:
        return f"user:{self.user_id}"


@dataclass(frozen=True)
class RequestFacts:
    requester: Requester
    ticket: CreatingTicket
    scope: SuppressionScope
    outcome: SuppressionOutcome
    expires_at: datetime | None
    tier0_entities: frozenset[str] = frozenset()
    """The scope's entities that are hosts of a tier-0 service (from the inventory)."""
    service_tier: ServiceCriticality | None = None
    """The tier of the scope's ``service``, when it names one."""
    active_total: int = 0
    active_for_source: int = 0
    starts_at: datetime | None = None
    """The activation, at an approval; ``None`` at the request (``now`` stands in)."""


def width_of(scope: SuppressionScope) -> SuppressionWidth:
    return scope.width


def scope_refusals(scope: SuppressionScope) -> list[SuppressionRefusalReason]:
    """SG11 and the floors of SG1 and SG2 on the scope's own words. A title prefix is
    measured as matching compares it (FT-090, FT-R8): ``"a      b"`` is ``"a b"``."""
    found: list[SuppressionRefusalReason] = []
    key = scope.detection
    if (
        key.empty
        or (
            key.title_prefix is not None
            and len(plain_casefold(key.title_prefix)) < MIN_TITLE_PREFIX_LENGTH
        )
        or (scope.entities and scope.service_id is not None)
        or any(e.split(":", 1)[0] not in KNOWN_ENTITY_KINDS for e in scope.entities)
    ):
        found.append(R.SCOPE_INVALID)
    if NEVER_SUPPRESSED & set(scope.severities):
        found.append(R.SEVERITY_NOT_SUPPRESSIBLE)
    if NEVER_KINDS & set(scope.kinds) or not set(scope.kinds) <= SUPPRESSIBLE_KINDS:
        found.append(R.KIND_NOT_SUPPRESSIBLE)
    if scope.source_id in NEVER_SOURCES:
        found.append(R.SOURCE_NOT_SUPPRESSIBLE)
    return found


def _role_refusal(
    roles: Collection[Role],
    scope: SuppressionScope,
    days: timedelta,
    guardrails: SuppressionGuardrails,
) -> SuppressionRefusalReason | None:
    """The width of at least one of the requester's roles covers the request."""
    widths: list[RoleWidth] = [
        w for r in roles if r in CREATOR_ROLES and (w := guardrails.width_for(r)) is not None
    ]
    if not widths or NEVER_CREATE_OR_APPROVE & set(roles):
        return R.ROLE_CANNOT_CREATE
    width = scope.width
    wide_enough = [w for w in widths if w.allows(width)]
    if not wide_enough:
        return R.SCOPE_TOO_WIDE_FOR_ROLE
    count = len(scope.entities)
    enough = [w for w in wide_enough if count <= w.max_entities]
    if not enough:
        return R.TOO_MANY_ENTITIES
    if not any(days <= timedelta(days=w.max_days) for w in enough):
        return R.SCOPE_TOO_WIDE_FOR_ROLE
    return None


def check_request(
    facts: RequestFacts, guardrails: SuppressionGuardrails | None, now: datetime
) -> tuple[SuppressionRefusalReason, ...]:
    """Every refusal of a request (and again at each approval, with ``starts_at`` set),
    in a stable order; empty when the request fits."""
    if guardrails is None:
        return (R.GUARDRAILS_UNAVAILABLE,)
    found = scope_refusals(facts.scope)
    ticket = facts.ticket
    if (
        ticket.type not in CREATING_TYPES
        or ticket.capability not in CREATING_CAPABILITIES
        or not ticket.may_update
        or ticket.closed
    ):
        found.append(R.CREATING_TICKET_INVALID)
    if ticket.classification is Classification.CID:
        found.append(R.CLASSIFICATION_NOT_SUPPRESSIBLE)
    if facts.tier0_entities or facts.service_tier is ServiceCriticality.TIER0:
        found.append(R.TIER0_SCOPE)
    if facts.requester.own_entity in facts.scope.entities:
        found.append(R.SELF_SCOPE)
    start = facts.starts_at or now
    days = timedelta(0)
    if facts.expires_at is None or facts.expires_at <= start:
        found.append(R.EXPIRY_MISSING)
    else:
        days = facts.expires_at - start
        if days > CODE_CEILING or days > timedelta(days=guardrails.max_days):
            found.append(R.EXPIRY_TOO_LONG)
    if any(s not in guardrails.severities for s in facts.scope.severities):
        found.append(R.SEVERITY_NOT_ALLOWED)
    elif any(s not in guardrails.outcomes.get(facts.outcome, ()) for s in facts.scope.severities):
        found.append(R.OUTCOME_NOT_ALLOWED)
    role = _role_refusal(facts.requester.roles, facts.scope, days, guardrails)
    if role is not None:
        found.append(role)
    if facts.active_total >= guardrails.max_active:
        found.append(R.TOO_MANY_ACTIVE)
    if facts.active_for_source >= guardrails.max_active_per_source:
        found.append(R.TOO_MANY_ACTIVE_FOR_SOURCE)
    return tuple(sorted(set(found), key=lambda r: list(R).index(r)))


def names_a_person(scope: SuppressionScope) -> bool:
    return any(e.startswith(f"{EntityKind.USER.value}:") for e in scope.entities)


def approval_steps(
    scope: SuppressionScope,
    days: timedelta,
    guardrails: SuppressionGuardrails,
    *,
    service_tier: ServiceCriticality | None = None,
    preview_per_day: int = 0,
) -> tuple[SuppressionApprovalStep, ...]:
    """The steps a suppression needs before it takes effect: always the peer step (Q2), and
    the SOC lead step when the guardrails require it or SG10 does."""
    rule = guardrails.soc_lead
    width = scope.width
    sg10_needs_lead = width is SuppressionWidth.SOURCE_RULE or names_a_person(scope)
    lead = (
        sg10_needs_lead
        or (
            rule.width_at_least is not None
            and WIDTH_ORDER.index(width) >= WIDTH_ORDER.index(rule.width_at_least)
        )
        or (rule.days_above is not None and days > timedelta(days=rule.days_above))
        or (service_tier is not None and service_tier in rule.service_tiers)
        or (rule.preview_above_per_day is not None and preview_per_day > rule.preview_above_per_day)
    )
    return (Step.PEER, Step.SOC_LEAD) if lead else (Step.PEER,)


@dataclass(frozen=True)
class Approver:
    user_id: str
    roles: frozenset[Role]
    earlier_steps: Mapping[str, SuppressionApprovalStep] = field(default_factory=dict)
    """Who filled which step of this revision so far (user id -> step)."""


def may_decide(
    step: SuppressionApprovalStep,
    approver: Approver,
    creator_id: str,
    scope: SuppressionScope,
    guardrails: SuppressionGuardrails | None,
) -> SuppressionRefusalReason | None:
    """Whether ``approver`` may fill ``step`` (SG8, SG9), compared by user id."""
    if guardrails is None:
        return R.GUARDRAILS_UNAVAILABLE
    if approver.user_id == creator_id:
        return R.APPROVER_IS_CREATOR
    if approver.user_id in approver.earlier_steps:
        return R.APPROVER_ALREADY_APPROVED
    if NEVER_CREATE_OR_APPROVE & approver.roles:
        return R.APPROVER_LACKS_ROLE
    if step is Step.PEER:
        allowed = PEER_ROLES & frozenset(guardrails.peer_roles)
        if not allowed & approver.roles:
            return R.APPROVER_LACKS_ROLE
    elif Role.SOC_LEAD not in approver.roles:
        return R.APPROVER_LACKS_ROLE
    if f"{EntityKind.USER.value}:{approver.user_id}" in scope.entities:
        return R.SELF_SCOPE
    return None


def missing_step(
    required: Sequence[SuppressionApprovalStep], done: Collection[SuppressionApprovalStep]
) -> SuppressionRefusalReason | None:
    """Before activation: ``soc_lead_required`` when the SOC lead step is required and not
    filled (SG10), ``approver_lacks_role`` when the peer step is missing."""
    if Step.PEER in required and Step.PEER not in done:
        return R.APPROVER_LACKS_ROLE
    if Step.SOC_LEAD in required and Step.SOC_LEAD not in done:
        return R.SOC_LEAD_REQUIRED
    return None


def check_renewal(
    state: SuppressionState,
    expires_at: datetime,
    renewals: int,
    guardrails: SuppressionGuardrails | None,
    now: datetime,
) -> SuppressionRefusalReason | None:
    """A renewal is possible within ``renewal.windowDays`` before expiry, or from
    ``suspended`` after a review; at most ``maxRenewals`` times (S2)."""
    if guardrails is None:
        return R.GUARDRAILS_UNAVAILABLE
    if renewals >= guardrails.max_renewals:
        return R.RENEWALS_EXHAUSTED
    if state is SuppressionState.SUSPENDED:
        return None
    if state is not SuppressionState.ACTIVE or now >= expires_at:
        return R.EXPIRY_MISSING
    if expires_at - now > timedelta(days=guardrails.renewal_window_days):
        return R.RENEWAL_TOO_EARLY
    return None


def outside_guardrails(
    scope: SuppressionScope,
    outcome: SuppressionOutcome,
    requester_roles: Collection[Role],
    starts_at: datetime,
    expires_at: datetime,
    guardrails: SuppressionGuardrails | None,
) -> tuple[SuppressionRefusalReason, ...]:
    """Why a suppression approved earlier is outside ``guardrails`` now (empty: it fits).

    The parts of :func:`check_request` that describe the suppression itself: its scope, its
    severities and outcome, its duration from ``starts_at`` and the width of the roles its
    creator requested it with. Not the creating ticket, the counts or the inventory, which
    were decided at the request (a tier-0 host is refused again per signal, SG7)."""
    if guardrails is None:
        return (R.GUARDRAILS_UNAVAILABLE,)
    found = scope_refusals(scope)
    days = expires_at - starts_at
    if days <= timedelta(0):
        found.append(R.EXPIRY_MISSING)
    elif days > CODE_CEILING or days > timedelta(days=guardrails.max_days):
        found.append(R.EXPIRY_TOO_LONG)
    if any(s not in guardrails.severities for s in scope.severities):
        found.append(R.SEVERITY_NOT_ALLOWED)
    elif any(s not in guardrails.outcomes.get(outcome, ()) for s in scope.severities):
        found.append(R.OUTCOME_NOT_ALLOWED)
    role = _role_refusal(frozenset(requester_roles), scope, max(days, timedelta(0)), guardrails)
    if role is not None:
        found.append(role)
    return tuple(sorted(set(found), key=lambda r: list(R).index(r)))


SEVERE_SIGNALS = NEVER_SUPPRESSED
"""A ``high`` or ``critical`` signal or incident is a later true positive (S4)."""


def is_true_positive(severity: SignalSeverity) -> bool:
    return severity in SEVERE_SIGNALS


def volume_review_due(matches_today: int, guardrails: SuppressionGuardrails | None) -> bool:
    """More than ``volumeReviewPerDay`` matches in a day (S4 trigger 3)."""
    return guardrails is not None and matches_today > guardrails.volume_review_per_day


def standing_rule_matches(rule: StandingRule, signal: MatchSignal) -> bool:
    """KN-013's ``Suppression.matches``, unchanged: every non-empty criterion must match;
    never ``high`` or ``critical``. Entity prefixes compare the signal's own refs."""
    if signal.severity in NEVER_SUPPRESSED:
        return False
    if rule.sources and signal.source_id not in rule.sources:
        return False
    if rule.kinds and signal.kind not in rule.kinds:
        return False
    if rule.severities and signal.severity not in rule.severities:
        return False
    if rule.categories and signal.category not in rule.categories:
        return False
    if rule.entity_prefixes and not any(
        ref.startswith(prefix) for ref in signal.entity_ids for prefix in rule.entity_prefixes
    ):
        return False
    lowered = signal.title.lower()
    return not rule.title_prefixes or any(
        lowered.startswith(p.lower()) for p in rule.title_prefixes
    )


def standing_match(table: StandingTable, signal: MatchSignal) -> StandingRule | None:
    """The first standing rule that matches, or ``None``."""
    return next((r for r in table.rules if standing_rule_matches(r, signal)), None)
