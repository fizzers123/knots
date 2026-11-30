"""What an ``sla`` version changes, as the structural diff of the impact report (FT-040).

The diff compares what new work items **get**, not the text: per ticket type, priority
and clock, the target before and after (a policy that is renamed or no longer assigned
changes nothing a work item gets), and every vulnerability day. Each line is

- ``narrower``: less time (or a clock added, or a type that had no SLA gets one): the
  control gets stricter;
- ``wider``: more time, a clock removed, around the clock → working days, or no SLA any
  more: the control gets weaker, so the promotion gate needs the owner approval
  (``gate.owner_approval_needed``: any wider line). This is the backlog's rule "a target
  can only be shortened without the owner's approval".

Two targets that are not comparable either way count as wider, as in RBAC. Nobody gains
or loses a permission: the people list of the report is always empty.
"""

from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.enums import TicketType
from vibesoar_policy.config.sla.compiled import CompiledSla, Target
from vibesoar_policy.config.sla.vocabulary import (
    CRITICALITY_ORDER,
    ENVIRONMENT_ORDER,
    PRIORITY_ORDER,
    SEVERITY_ORDER,
    at_most,
)


def _label(target: Target | None) -> str | None:
    if target is None:
        return None
    return f"{target.minutes}m working days" if target.business_hours else f"{target.minutes}m"


def target_direction(before: Target | None, after: Target | None) -> ImpactDirection | None:
    """``narrower`` for less time, ``wider`` for more (or not comparable), ``None`` same."""
    if before == after or (
        before is not None
        and after is not None
        and (before.minutes, before.business_hours) == (after.minutes, after.business_hours)
    ):
        return None
    if before is None:
        return ImpactDirection.NARROWER
    if after is None:
        return ImpactDirection.WIDER
    if at_most(after.minutes, after.business_hours, before.minutes, before.business_hours):
        return ImpactDirection.NARROWER
    return ImpactDirection.WIDER


def _clock_lines(before: CompiledSla, after: CompiledSla) -> list[ImpactDiffLine]:
    lines: list[ImpactDiffLine] = []
    for ticket_type in TicketType:
        for priority in PRIORITY_ORDER:
            old = before.policy_for(ticket_type, priority)
            new = after.policy_for(ticket_type, priority)
            names = sorted(
                {t.name for t in (old.targets if old else ())}
                | {t.name for t in (new.targets if new else ())}
            )
            for name in names:
                was = None if old is None else old.target(name)
                now = None if new is None else new.target(name)
                direction = target_direction(was, now)
                if direction is None:
                    continue
                lines.append(
                    ImpactDiffLine(
                        area=ImpactArea.SLA_TARGET,
                        path=f"assignments.ticketTypes.{ticket_type.value}.{priority.value}.{name}",
                        ticket_type=ticket_type,
                        before=_label(was),
                        after=_label(now),
                        direction=direction,
                    )
                )
    return lines


def _day_line(path: str, was: int, now: int) -> ImpactDiffLine | None:
    if was == now:
        return None
    return ImpactDiffLine(
        area=ImpactArea.VULNERABILITY_DAYS,
        path=path,
        ticket_type=TicketType.VULNERABILITY,
        before=f"{was}d",
        after=f"{now}d",
        direction=ImpactDirection.NARROWER if now < was else ImpactDirection.WIDER,
    )


def structural_diff(before: CompiledSla, after: CompiledSla) -> list[ImpactDiffLine]:
    """Every change a new work item sees, in a stable order."""
    lines = _clock_lines(before, after)
    for environment in ENVIRONMENT_ORDER:
        for criticality in CRITICALITY_ORDER:
            line = _day_line(
                f"vulnerability.hostDays.{environment.value}.{criticality.value}",
                before.host_days(environment, criticality),
                after.host_days(environment, criticality),
            )
            if line is not None:
                lines.append(line)
    for severity in SEVERITY_ORDER:
        line = _day_line(
            f"vulnerability.severityDays.{severity.value}",
            before.severity_days(severity),
            after.severity_days(severity),
        )
        if line is not None:
            lines.append(line)
    return lines
