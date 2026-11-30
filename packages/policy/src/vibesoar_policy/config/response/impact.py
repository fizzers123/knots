"""What a ``response`` version changes, as the structural diff of the impact report (FT-031).

The diff compares the compiled values per playbook, never the text. Each line is

- ``wider`` when a playbook may do more, or with fewer people looking: a **higher limit**
  (``<name>Limit``), a **higher** or removed ``approvalFromRisk`` (fewer gates), **fewer
  excluded tiers**, **more days** (``<name>Days``, an indicator blocked for longer), or a
  playbook given values for the first time (it can run). The promotion gate then needs the
  owner approval (ADR 0025 S6: the team ``soc-leads``, approving role ``soc_lead``);
- ``narrower`` when it may do less: a lower limit, a lower or added ``approvalFromRisk``,
  more excluded tiers, fewer days, a playbook's values removed (it cannot run);
- ``both`` for any other change (another enum value, a new playbook version): the owner
  approves it too, as every line that is not narrower.

A value is shown when it is an enum or a number (``DiffValue``), else as a short hash.
Nobody gains or loses a permission: the people list of the report is always empty. The
previews of the suite's cases under PROD and the candidate (steps, targets, limits,
approvals) are computed by the worker (``vibesoar_worker.playbooks.suite``).
"""

import hashlib
import re

from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.enums import RiskClass
from vibesoar_policy.config.response.compiled import CompiledResponse, ConfigValue, PlaybookValues
from vibesoar_policy.config.response.vocabulary import (
    APPROVAL_FROM_RISK,
    DAYS_SUFFIX,
    EXCLUDED_SERVICE_TIERS,
    LIMIT_SUFFIX,
)

W = ImpactDirection.WIDER
N = ImpactDirection.NARROWER
B = ImpactDirection.BOTH
_DIFF_VALUE = re.compile(r"^[A-Za-z0-9_.,:/\[\]+ -]{0,200}$")
_RISKS = [r.value for r in RiskClass]


def _label(value: ConfigValue | None) -> str | None:
    if value is None:
        return None
    text = (
        ",".join(str(v).lower() if isinstance(v, bool) else str(v) for v in value)
        if isinstance(value, tuple)
        else (str(value).lower() if isinstance(value, bool) else str(value))
    )
    if isinstance(value, tuple) and not value:
        text = "[]"
    return (
        text
        if _DIFF_VALUE.fullmatch(text)
        else "h:" + hashlib.sha256(text.encode()).hexdigest()[:8]
    )


def _line(
    path: str, before: ConfigValue | None, after: ConfigValue | None, direction: ImpactDirection
) -> ImpactDiffLine | None:
    b, a = _label(before), _label(after)
    if b == a:
        return None
    return ImpactDiffLine(
        area=ImpactArea.PLAYBOOK_CONFIG, path=path, before=b, after=a, direction=direction
    )


def _rank(value: ConfigValue | None) -> int:
    """A risk's rank; absent ranks above ``critical`` (no gate at all)."""
    return _RISKS.index(value) if isinstance(value, str) and value in _RISKS else len(_RISKS)


def _number(value: ConfigValue | None) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def direction_of(
    key: str, before: ConfigValue | None, after: ConfigValue | None
) -> ImpactDirection:
    if key.endswith((LIMIT_SUFFIX, DAYS_SUFFIX)):
        b, a = _number(before), _number(after)
        if b is None or a is None:
            return W if a is not None or b is None else N
        return W if a > b else N
    if key == APPROVAL_FROM_RISK:
        return W if _rank(after) > _rank(before) else N
    if key == EXCLUDED_SERVICE_TIERS:
        old = set(before) if isinstance(before, tuple) else set()
        new = set(after) if isinstance(after, tuple) else set()
        if new <= old:
            return W
        return N if old <= new else B
    return B


def _playbook_lines(
    name: str, before: PlaybookValues, after: PlaybookValues
) -> list[ImpactDiffLine]:
    lines: list[ImpactDiffLine | None] = []
    if before.playbook_version != after.playbook_version:
        lines.append(
            _line(f"{name}.playbookVersion", before.playbook_version, after.playbook_version, B)
        )
    for key in sorted(set(before.values) | set(after.values)):
        old, new = before.values.get(key), after.values.get(key)
        lines.append(_line(f"{name}.values.{key}", old, new, direction_of(key, old, new)))
    return [line for line in lines if line is not None]


def structural_diff(before: CompiledResponse, after: CompiledResponse) -> list[ImpactDiffLine]:
    found: list[ImpactDiffLine] = []
    for name in sorted(set(before.playbooks) | set(after.playbooks)):
        old, new = before.values_for(name), after.values_for(name)
        if old is None and new is not None:
            line = _line(name, None, f"v{new.playbook_version}", W)
        elif new is None and old is not None:
            line = _line(name, f"v{old.playbook_version}", None, N)
        else:
            line = None
            if old is not None and new is not None:
                found.extend(_playbook_lines(name, old, new))
        if line is not None:
            found.append(line)
    return found
