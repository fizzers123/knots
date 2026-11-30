"""Test data in PROD (LIVE L9, L12): what a work item tagged ``testing`` never counts in.

Canary work items, scenario runs and operator rehearsals carry the system tag
``testing``. They live in the canary namespace, belong to the system team
``knots-canary`` and are counted nowhere: not in SLA clocks or metrics, not in reporting
obligations, not in notifications, not in analyst queues, home pages or the business
counts of the sources dashboard. An automation never runs a real action for them, only
the dry run.

**Who reads canary items** (decision G3, GP-006). A *canary item*
(:func:`is_canary_item`) is read, read only, by the people who run and watch canaries:
``soc_lead`` and ``auditor`` (:data:`TEST_ITEM_READERS`), and only in lists with
``includeTesting=true`` ("Show test items"). Nobody changes one through the API: every
other action on it is refused (``Reason.TEST_ITEM_READ_ONLY``). It still counts nowhere.
``platform_admin`` is left out on purpose, see :data:`TEST_ITEM_READERS`.

Every place that counts, notifies, reports or acts calls one of these predicates; none of
them has its own copy of the rule. The list default is ``TicketQuery.excluded_tags``.

**Which signal is ``testing``** (ADR 0015 trust model, security review LR-1). Names are
not proof: an attacker with local admin can rename a laptop ``CANARY-WS-07``, and the
canary definitions are in the repository for anyone to read. So a signal is ``testing``
only when **both** hold (:func:`classify_signal`):

1. a canary run **registered** the signal before it injected the event (the run row
   stores the signal ids it will produce, :class:`CanaryRegistration`), and
2. **every** entity the signal names is one of the entities that run declared in
   ``definitions.yaml`` (:func:`in_canary_namespace` with the run's explicit list).

A signal that looks like a canary (:func:`canary_lookalike`: a reserved address, a
``canary-*.example`` domain or a ``canary-`` key) without a registration is a **real**
signal: it escalates like any other and is flagged ``canary_impersonation`` (possible
tampering). The look-alike test never decides ``testing`` on its own any more. A real
alert that merely mentions a canary entity stays real, so nobody can hide an incident by
planting a canary name or address in it.
"""

import ipaddress
import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from enum import StrEnum

from vibesoar_contracts.content_tests import (
    CANARY_DOMAIN_PATTERN,
    CANARY_IP_RANGE,
    CANARY_KEY_PREFIX,
    CANARY_TEAM_ID,
)
from vibesoar_contracts.enums import Role
from vibesoar_contracts.tags import DEFAULT_EXCLUDED_TAGS, TESTING_TAG

_DOMAIN = re.compile(CANARY_DOMAIN_PATTERN)
_FIRST, _LAST = (ipaddress.IPv4Address(a) for a in CANARY_IP_RANGE)
_KEY = re.compile(r"^[a-z0-9][a-z0-9._-]{0,120}$")


class Purpose(StrEnum):
    """Where a work item may count. A ``testing`` item counts in none of them."""

    SLA = "sla"
    METRICS = "metrics"
    REPORTING = "reporting"
    NOTIFICATIONS = "notifications"
    ANALYST_QUEUES = "analyst_queues"
    HOME = "home"
    SOURCE_COUNTS = "source_counts"


class AutomationMode(StrEnum):
    LIVE = "live"
    DRY_RUN = "dry_run"
    """Preview only: no action reaches a product."""


def is_testing(tags: Iterable[str]) -> bool:
    return TESTING_TAG in set(tags)


def counts_in(tags: Iterable[str], purpose: Purpose) -> bool:
    """Whether a work item with ``tags`` counts for ``purpose``. Deny for ``testing``.
    The answer is the same for every purpose today; callers name theirs."""
    del purpose
    return not is_testing(tags)


def sla_applies(tags: Iterable[str]) -> bool:
    return counts_in(tags, Purpose.SLA)


def reporting_applies(tags: Iterable[str]) -> bool:
    """Reporting obligations and their deadlines (FINMA, ISG, DORA)."""
    return counts_in(tags, Purpose.REPORTING)


def notifies(tags: Iterable[str]) -> bool:
    return counts_in(tags, Purpose.NOTIFICATIONS)


def in_metrics(tags: Iterable[str]) -> bool:
    return counts_in(tags, Purpose.METRICS)


def in_analyst_queue(tags: Iterable[str], assignment_group_id: str | None) -> bool:
    """A work item shows in an analyst queue, count or home page only when it is not
    ``testing`` and does not belong to the system team ``knots-canary``."""
    return counts_in(tags, Purpose.ANALYST_QUEUES) and assignment_group_id != CANARY_TEAM_ID


def automation_mode(
    *, ticket_tags: Iterable[str] = (), signal_testing: bool = False
) -> AutomationMode:
    """A rule fired by a ``testing`` signal or on a ``testing`` work item runs as a dry
    run, whatever the rule says."""
    if signal_testing or is_testing(ticket_tags):
        return AutomationMode.DRY_RUN
    return AutomationMode.LIVE


def may_run_real_action(*, ticket_tags: Iterable[str] = (), signal_testing: bool = False) -> bool:
    return (
        automation_mode(ticket_tags=ticket_tags, signal_testing=signal_testing)
        is AutomationMode.LIVE
    )


TEST_ITEM_READERS: frozenset[Role] = frozenset({Role.SOC_LEAD, Role.AUDITOR})
"""Roles that read canary items (decision G3), when the caller works in them **now**
(``Subject.roles`` holds the activated roles; an eligible role that is not activated
gives nothing). Read only, never a queue, never a count.

``platform_admin`` is deliberately not one (NFR-04, "no business data by default"):

- the admin's ban on business data is a property of the role everywhere else (no ticket
  rule at all, clearance held at ``internal`` in the policy and in row level security,
  read grants do not lift it). A ticket read that hinges on data facts would be the first
  hole in it, and those facts rest on rows the shared ``app_rw`` login can write
  (threat model LT-C5): a compromised API process that forges a consistent canary set
  would turn a real incident into one an admin reads;
- canary items are routed like real alerts (``confidential`` by default), so an admin
  would also need their clearance raised above ``internal`` in row level security;
- admins already see what running a canary needs: ``canary.read`` (runs, steps,
  verdicts, durations, the step that failed), flow health and the rollback.
"""


def is_canary_item(
    tags: Iterable[str], assignment_group_id: str | None, signals_registered: Iterable[bool]
) -> bool:
    """A work item KNOTS made for a canary run, decided on what only KNOTS sets, never on
    a name or an address (LR-1):

    - the system tag ``testing`` (system scope only, migration 0014),
    - the system team ``knots-canary`` (refused for people, LR-5), and
    - at least one linked signal, and **every** linked signal ``testing`` and registered
      by a canary run (``signals_registered``, one flag per linked signal; the database
      refuses ``signals.testing`` without that registration, migration 0015).

    The same facts as the integrity sweep's clean case (``vibesoar.canary.integrity``).
    A look-alike alert is a real signal (:func:`classify_signal`), so its item fails the
    last condition, and an operator rehearsal fails the team: neither becomes readable
    through this rule."""
    flags = list(signals_registered)
    return is_testing(tags) and assignment_group_id == CANARY_TEAM_ID and bool(flags) and all(flags)


def reads_test_items(roles: Iterable[Role]) -> bool:
    """Whether a caller working in ``roles`` reads canary items (:data:`TEST_ITEM_READERS`)."""
    return bool(TEST_ITEM_READERS & set(roles))


def excluded_tags(exclude_tag: Iterable[str], *, include_testing: bool) -> frozenset[str]:
    """The ``none of`` filter of a list, queue, count or search."""
    default = frozenset() if include_testing else DEFAULT_EXCLUDED_TAGS
    return frozenset(exclude_tag) | default


def matches_tag_filter(
    tags: Iterable[str], *, any_of: Iterable[str] = (), none_of: Iterable[str] = ()
) -> bool:
    """``tag`` (any of, ignored when empty) and ``excludeTag`` (none of)."""
    present = set(tags)
    wanted = set(any_of)
    if wanted and not present & wanted:
        return False
    return not present & set(none_of)


def canary_lookalike(entity_id: str) -> bool:
    """Whether an entity id *looks like* a canary: ``ip:198.51.100.250`` to ``.254``,
    ``domain:canary-*.example``, or any other kind whose key starts with ``canary-``
    (``device:canary-ws-01``). A format test only: it validates the authoring of
    ``definitions.yaml`` and flags look-alikes (``canary_impersonation``); it never makes
    a signal ``testing`` (anyone can name a host ``canary-*``)."""
    kind, sep, key = entity_id.partition(":")
    if not sep or not key:
        return False
    if kind == "ip":
        try:
            address = ipaddress.ip_address(key)
        except ValueError:
            return False
        return isinstance(address, ipaddress.IPv4Address) and _FIRST <= address <= _LAST
    if kind == "domain":
        return _DOMAIN.match(key) is not None
    return key.startswith(CANARY_KEY_PREFIX) and _KEY.match(key) is not None


def in_canary_namespace(entity_id: str, declared: Collection[str]) -> bool:
    """An entity of the canary namespace: one of the ``declared`` canary entities (the
    explicit list of ``definitions.yaml``, for a signal the list of the run that
    registered it) that also has the reserved format. A ``canary-`` prefix alone is not
    enough."""
    return entity_id in declared and canary_lookalike(entity_id)


class SignalTrust(StrEnum):
    """What the intake records for a signal (``Signal.testing`` and its integrity reason)."""

    REAL = "real"
    TESTING = "testing"
    """Registered by a canary run, every entity one of that run's canary entities."""
    CANARY_IMPERSONATION = "canary_impersonation"
    """Looks like a canary, but no canary run registered it: a **real** signal, flagged
    as possible tampering."""


INTEGRITY_REASONS = frozenset({SignalTrust.CANARY_IMPERSONATION.value})
"""Values of ``signals.integrity_reason`` (migration 0015)."""


@dataclass(frozen=True)
class CanaryRegistration:
    """What a canary run registered before it injected its events (``canary_runs``
    ``registered_signal_ids`` and ``canary_entity_ids``)."""

    run_id: str
    signal_ids: frozenset[str]
    entity_ids: frozenset[str]


def classify_signal(
    signal_id: str, entity_refs: Iterable[str], registration: CanaryRegistration | None
) -> SignalTrust:
    """``testing`` only for a registered signal whose entities are all canary entities of
    the registering run; a look-alike without registration is real and flagged. The run's
    own event with other entities is a broken flow, not an impersonation: it is real (the
    safe direction) and the canary fails on it."""
    refs = set(entity_refs)
    if registration is not None and signal_id in registration.signal_ids:
        if refs and all(in_canary_namespace(r, registration.entity_ids) for r in refs):
            return SignalTrust.TESTING
        return SignalTrust.REAL
    if any(canary_lookalike(r) for r in refs):
        return SignalTrust.CANARY_IMPERSONATION
    return SignalTrust.REAL


def signal_is_testing(
    signal_id: str, entity_refs: Iterable[str], registration: CanaryRegistration | None
) -> bool:
    """``Signal.testing`` (:func:`classify_signal`)."""
    return classify_signal(signal_id, entity_refs, registration) is SignalTrust.TESTING


def may_correlate(*, signal_testing: bool, ticket_tags: Iterable[str]) -> bool:
    """A ``testing`` signal joins only ``testing`` work items, and a real one only real
    ones: test data never lands in a real case, and a canary never absorbs a real alert."""
    return signal_testing == is_testing(ticket_tags)
