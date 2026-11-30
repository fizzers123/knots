"""The guardrails of the ``sla`` domain, SLA1 to SLA6, one function each (code, never content).

Each returns the refusals it finds, with a schema path, a reason code and its guardrail.
:func:`check_compiled` runs all of them; the compiler, the loader (``load_compiled``) and
the sync call it, so no process ever uses a value that breaks one (G16).

- **SLA1** every ticket type has a policy; every policy named exists and has the priority
  it is assigned to (``ticket_type_without_policy``, ``unknown_policy``,
  ``policy_priority_mismatch``);
- **SLA2** every clock can be met by the workflow of each type it applies to; a clock name
  once per policy (``target_never_met``, ``duplicate_target``);
- **SLA3** never longer than the regulatory clock: the assessment of a critical or high
  incident runs around the clock, within 24 h (``assessment_target_missing``,
  ``regulatory_clock_exceeded``);
- **SLA4** a more urgent priority never has more time, nor fewer clocks, than a less urgent
  one of the same type (``priority_order_inverted``);
- **SLA5** vulnerability days for every environment; a more critical host, a production
  host or a higher severity never has more days (``vulnerability_days_missing``,
  ``vulnerability_order_inverted``);
- **SLA6** no pause states until the clocks can pause (``pause_not_supported``).

"A target can only be shortened without the owner's approval" is not a guardrail of one
value but of a change: the impact report marks a longer target ``wider`` and the promotion
gate then needs the owner approval (``vibesoar_policy.config.sla.impact``).
"""

from collections.abc import Callable
from itertools import pairwise

from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.workflows import workflow_for
from vibesoar_policy.config.refusals import DomainGuardrail, Refusal, RefusalReason
from vibesoar_policy.config.sla.compiled import CompiledSla, Policy
from vibesoar_policy.config.sla.vocabulary import (
    ASSESSMENT_TARGET,
    CLOCK_MET_STATES,
    CRITICALITY_ORDER,
    ENVIRONMENT_ORDER,
    PRIORITY_ORDER,
    REGULATORY_ASSESSMENT_MINUTES,
    REGULATORY_PRIORITIES,
    REGULATORY_TYPES,
    REQUIRED_TYPES,
    SEVERITY_ORDER,
    at_most,
)

R = RefusalReason
G = DomainGuardrail


def every_type_has_a_policy(compiled: CompiledSla) -> list[Refusal]:
    """SLA1 (every ticket type of version 1; a later type may be assigned, ``OPTIONAL_TYPES``)."""
    found: list[Refusal] = []
    for ticket_type in TicketType:
        assigned = compiled.assignments.get(ticket_type)
        if assigned is None and ticket_type not in REQUIRED_TYPES:
            continue
        path = f"assignments.ticketTypes.{ticket_type.value}"
        if assigned is None or all(p is None for p in assigned.values()):
            found.append(Refusal(path, R.TICKET_TYPE_WITHOUT_POLICY, domain_guardrail=G.SLA1))
            continue
        for priority, policy_id in assigned.items():
            if policy_id is None:
                continue
            policy = compiled.policies.get(policy_id)
            if policy is None:
                found.append(
                    Refusal(f"{path}.{priority.value}", R.UNKNOWN_POLICY, domain_guardrail=G.SLA1)
                )
            elif policy.priority is not priority:
                found.append(
                    Refusal(
                        f"{path}.{priority.value}",
                        R.POLICY_PRIORITY_MISMATCH,
                        domain_guardrail=G.SLA1,
                    )
                )
    return found


def _met_by(clock: str, ticket_type: TicketType) -> bool:
    """Whether ``clock`` can stop on ``ticket_type``'s workflow. A clock without met
    states stops when the work item leaves its initial state."""
    states = CLOCK_MET_STATES.get(clock)
    workflow = workflow_for(ticket_type)
    if states is None:
        return any(t.from_state == workflow.initial_state for t in workflow.transitions)
    return bool(states & set(workflow.states))


def clocks_can_be_met(compiled: CompiledSla) -> list[Refusal]:
    """SLA2."""
    found: list[Refusal] = []
    for policy in compiled.policies.values():
        names = [t.name for t in policy.targets]
        if len(set(names)) != len(names):
            found.append(
                Refusal(
                    f"policies.policies.{policy.id}.targets",
                    R.DUPLICATE_TARGET,
                    domain_guardrail=G.SLA2,
                )
            )
    for ticket_type, assigned in compiled.assignments.items():
        for priority, policy_id in assigned.items():
            assigned_policy = None if policy_id is None else compiled.policies.get(policy_id)
            if assigned_policy is None:
                continue
            for target in assigned_policy.targets:
                if not _met_by(target.name, ticket_type):
                    path = (
                        f"assignments.ticketTypes.{ticket_type.value}.{priority.value}"
                        f".{target.name}"
                    )
                    found.append(Refusal(path, R.TARGET_NEVER_MET, domain_guardrail=G.SLA2))
    return found


def regulatory_ceiling(compiled: CompiledSla) -> list[Refusal]:
    """SLA3."""
    found: list[Refusal] = []
    for ticket_type in sorted(REGULATORY_TYPES):
        for priority in PRIORITY_ORDER:
            if priority not in REGULATORY_PRIORITIES:
                continue
            path = f"assignments.ticketTypes.{ticket_type.value}.{priority.value}"
            policy = compiled.policy_for(ticket_type, priority)
            target = None if policy is None else policy.target(ASSESSMENT_TARGET)
            if target is None:
                found.append(Refusal(path, R.ASSESSMENT_TARGET_MISSING, domain_guardrail=G.SLA3))
            elif (
                not at_most(
                    target.minutes, target.business_hours, REGULATORY_ASSESSMENT_MINUTES, False
                )
                or target.business_hours
            ):
                found.append(
                    Refusal(
                        f"{path}.{ASSESSMENT_TARGET}",
                        R.REGULATORY_CLOCK_EXCEEDED,
                        domain_guardrail=G.SLA3,
                    )
                )
    return found


def _no_more_time(urgent: Policy, calm: Policy) -> list[str]:
    """Clock names where ``urgent`` has more time than ``calm``, or lacks a clock it has."""
    inverted: list[str] = []
    for target in calm.targets:
        mine = urgent.target(target.name)
        if mine is None or not at_most(
            mine.minutes, mine.business_hours, target.minutes, target.business_hours
        ):
            inverted.append(target.name)
    return inverted


def priorities_in_order(compiled: CompiledSla) -> list[Refusal]:
    """SLA4."""
    found: list[Refusal] = []
    for ticket_type, assigned in compiled.assignments.items():
        chain = [
            (priority, compiled.policies.get(policy_id))
            for priority in PRIORITY_ORDER
            if (policy_id := assigned.get(priority)) is not None
        ]
        present = [(p, policy) for p, policy in chain if policy is not None]
        for (priority, urgent), (_, calm) in pairwise(present):
            for name in _no_more_time(urgent, calm):
                path = f"assignments.ticketTypes.{ticket_type.value}.{priority.value}.{name}"
                found.append(Refusal(path, R.PRIORITY_ORDER_INVERTED, domain_guardrail=G.SLA4))
    return found


def vulnerability_in_order(compiled: CompiledSla) -> list[Refusal]:
    """SLA5."""
    found: list[Refusal] = []
    table = compiled.host_days_table
    for environment in ENVIRONMENT_ORDER:
        if environment not in table:
            found.append(
                Refusal(
                    f"vulnerability.hostDays.{environment.value}",
                    R.VULNERABILITY_DAYS_MISSING,
                    domain_guardrail=G.SLA5,
                )
            )
    if found:
        return found
    for environment in ENVIRONMENT_ORDER:
        row = table[environment]
        for urgent, calm in pairwise(CRITICALITY_ORDER):
            if row[urgent] > row[calm]:
                path = f"vulnerability.hostDays.{environment.value}.{urgent.value}"
                found.append(Refusal(path, R.VULNERABILITY_ORDER_INVERTED, domain_guardrail=G.SLA5))
    for urgent_env, calm_env in pairwise(ENVIRONMENT_ORDER):
        for criticality in CRITICALITY_ORDER:
            if table[urgent_env][criticality] > table[calm_env][criticality]:
                path = f"vulnerability.hostDays.{urgent_env.value}.{criticality.value}"
                found.append(Refusal(path, R.VULNERABILITY_ORDER_INVERTED, domain_guardrail=G.SLA5))
    severity = compiled.severity_days_table
    for urgent_sev, calm_sev in pairwise(SEVERITY_ORDER):
        if severity[urgent_sev] > severity[calm_sev]:
            path = f"vulnerability.severityDays.{urgent_sev.value}"
            found.append(Refusal(path, R.VULNERABILITY_ORDER_INVERTED, domain_guardrail=G.SLA5))
    return found


def no_pause_states(compiled: CompiledSla) -> list[Refusal]:
    """SLA6: the clocks cannot pause yet, so a policy that names pause states would
    promise something no clock does."""
    return [
        Refusal(
            f"policies.policies.{p.id}.pauseStates", R.PAUSE_NOT_SUPPORTED, domain_guardrail=G.SLA6
        )
        for p in compiled.policies.values()
        if p.pause_states
    ]


GUARDRAILS: tuple[Callable[[CompiledSla], list[Refusal]], ...] = (
    every_type_has_a_policy,
    clocks_can_be_met,
    regulatory_ceiling,
    priorities_in_order,
    vulnerability_in_order,
    no_pause_states,
)


def check_compiled(compiled: CompiledSla) -> list[Refusal]:
    """Every guardrail on one compiled value; empty when it passes all of them."""
    return [refusal for guardrail in GUARDRAILS for refusal in guardrail(compiled)]
