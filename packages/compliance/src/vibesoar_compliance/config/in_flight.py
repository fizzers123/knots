"""The deadlines of a reporting clock that started under an earlier version (FT-050).

A reporting obligation starts when its work item is created: from then on its clocks run
from discovery, decided or not. A promotion applies in full to obligations that start
after it. For an obligation that started under an earlier version (``started``), each
deadline is the **earlier** of the two versions' due times:

- a promotion that gives more time never moves a running clock later: the due time the
  reporting officer saw, and maybe planned the report by, stays;
- a promotion that corrects a deadline to less time (the data read the law wrongly) does
  apply to running clocks. Unlike an SLA, which is the bank's promise and is kept as it
  was promised (FT-040), a reporting deadline is the authority's: a running clock that
  kept the wrong, longer reading would show a due time after the legal one;
- a rule only one of the two versions has keeps its clock (a rule added by a correction
  runs at once; a rule a later version dropped still runs for obligations that started
  with it).

This is ADR 0017's rule for approvals in flight ("the stricter of the version at
submission and the current one") applied to reporting clocks. Each version's due time is
computed with its own calendar.

The same holds for a rule's ``kind`` (ADR 0028 PD5): a rule that is ``statutory`` in
either version stays a legal deadline for the running clock, so a relabelling to
``target`` never drops the reasons a late submission of it needs.
"""

from vibesoar_compliance.clock import Anchors, compute_deadlines
from vibesoar_compliance.documents import RegimeDocument
from vibesoar_contracts.compliance import ComputedDeadline, DeadlineKind


def _stricter_kind(a: ComputedDeadline, b: ComputedDeadline) -> DeadlineKind:
    if DeadlineKind.STATUTORY in (a.kind, b.kind):
        return DeadlineKind.STATUTORY
    return DeadlineKind.TARGET


def in_flight_deadlines(
    started: RegimeDocument | None, current: RegimeDocument, anchors: Anchors
) -> list[ComputedDeadline]:
    """One deadline per rule: the current version's rules in their order, then the rules
    only ``started`` has. ``started`` ``None`` (the obligation started before the domain's
    first activation, or under the version in force) gives ``compute_deadlines(current)``."""
    now = compute_deadlines(current, anchors)
    if started is None or started == current:
        return now
    then = {d.rule_id: d for d in compute_deadlines(started, anchors)}
    merged: list[ComputedDeadline] = []
    for deadline in now:
        before = then.pop(deadline.rule_id, None)
        if before is None:
            merged.append(deadline)
            continue
        kind = _stricter_kind(before, deadline)
        if before.due_at is not None and (
            deadline.due_at is None or before.due_at < deadline.due_at
        ):
            merged.append(deadline.model_copy(update={"due_at": before.due_at, "kind": kind}))
        else:
            merged.append(deadline.model_copy(update={"kind": kind}))
    merged += [then[d.id] for d in started.regime.deadlines if d.id in then]
    return merged
