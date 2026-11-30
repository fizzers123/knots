"""Cross-domain dependencies of a connector promotion (CG20, K14).

- ``action_in_use``: the version removes an action that a PROD playbook uses. The PROD
  playbooks are the library the worker runs (``vibesoar_worker/playbooks/library``,
  located without importing the worker, as ``flows.canaries`` locates the canaries; until
  CF-055 makes them the ``response`` domain). They are read with the safe loader and
  validated as ``PlaybookDefinition``.
- ``automation_risk_raised``: the version raises an action's effective risk class above
  the ``maxRiskClass`` a switched-on automation rule was approved with, for an action its
  playbook runs. The rule must be approved again first; nothing is switched off
  automatically.

Fail closed: when the PROD playbooks cannot be read, the promotion is refused
(``playbooks_unavailable``) instead of being let through unchecked.
"""

import importlib.util
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import yaml
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.connector_content import (
    ConnectorDependency,
    ConnectorDependencyKind,
    risk_rank,
)
from vibesoar_contracts.enums import RiskClass
from vibesoar_contracts.playbooks import ActionStep, PlaybookDefinition, walk_steps
from vibesoar_db import models as db

MAX_PLAYBOOK_BYTES = 256 * 1024


class PlaybooksUnavailableError(RuntimeError):
    """The PROD playbooks cannot be read: the dependency check cannot pass."""


def shipped_library() -> Path | None:
    """``vibesoar_worker/playbooks/library`` of the installed worker, if any."""
    try:
        spec = importlib.util.find_spec("vibesoar_worker")
    except (ImportError, ValueError):
        return None
    if spec is None or not spec.submodule_search_locations:
        return None
    for location in spec.submodule_search_locations:
        candidate = Path(location) / "playbooks" / "library"
        if candidate.is_dir():
            return candidate
    return None


@cache
def _read_library(path: Path) -> Mapping[str, frozenset[str]]:
    found: dict[str, frozenset[str]] = {}
    try:
        files = sorted(path.glob("*.yaml"))
        for file in files:
            raw = file.read_bytes()
            if len(raw) > MAX_PLAYBOOK_BYTES:
                raise PlaybooksUnavailableError("too_large")
            definition = PlaybookDefinition.model_validate(yaml.safe_load(raw))
            found[definition.id] = frozenset(
                step.action_id
                for step, _ in walk_steps(definition.steps)
                if isinstance(step, ActionStep)
            )
    except (OSError, yaml.YAMLError, ValidationError):
        raise PlaybooksUnavailableError("unreadable") from None
    return found


def playbook_actions(path: Path | None) -> Mapping[str, frozenset[str]]:
    """Playbook id to the action ids it runs. Raises ``PlaybooksUnavailableError``."""
    found = path if path is not None else shipped_library()
    if found is None or not found.is_dir():
        raise PlaybooksUnavailableError("missing")
    return _read_library(found)


def effective_risks(compiled: CompiledDefinition | None) -> dict[str, RiskClass]:
    """Action id to the effective risk class: the definition's, else the kind's floor."""
    if compiled is None or compiled.connector is None:
        return {}
    risks: dict[str, RiskClass] = {}
    for action_id, impl in compiled.connector.actions.items():
        kind = ACTION_KINDS.get(action_id)
        risk = impl.risk_class or (kind.risk_floor if kind is not None else RiskClass.CRITICAL)
        risks[action_id] = risk
    return risks


@dataclass(frozen=True)
class EnabledRule:
    rule_id: str
    playbook_id: str
    max_risk_class: RiskClass | None


async def enabled_rules(session: AsyncSession) -> list[EnabledRule]:
    rows = await session.execute(
        select(
            db.AutomationRule.id, db.AutomationRule.playbook_id, db.AutomationRule.max_risk_class
        )
        .where(db.AutomationRule.enabled.is_(True))
        .order_by(db.AutomationRule.id)
    )
    return [EnabledRule(rule_id, playbook, risk) for rule_id, playbook, risk in rows]


def dependencies(
    *,
    prod: CompiledDefinition | None,
    candidate: CompiledDefinition,
    playbooks: Mapping[str, frozenset[str]],
    rules: list[EnabledRule],
) -> list[ConnectorDependency]:
    """CG20 for ``candidate`` against the version PROD runs."""
    before, after = effective_risks(prod), effective_risks(candidate)
    found: list[ConnectorDependency] = []
    for action_id in sorted(set(before) - set(after)):
        for playbook_id, actions in sorted(playbooks.items()):
            if action_id in actions:
                found.append(
                    ConnectorDependency(
                        kind=ConnectorDependencyKind.ACTION_IN_USE,
                        action_id=action_id,
                        playbook_id=playbook_id,
                    )
                )
    for rule in rules:
        allowed = rule.max_risk_class or RiskClass.LOW
        for action_id in sorted(playbooks.get(rule.playbook_id, frozenset()) & set(after)):
            risk = after[action_id]
            raised = action_id not in before or risk_rank(risk) > risk_rank(before[action_id])
            if raised and risk_rank(risk) > risk_rank(allowed):
                found.append(
                    ConnectorDependency(
                        kind=ConnectorDependencyKind.AUTOMATION_RISK_RAISED,
                        action_id=action_id,
                        automation_rule_id=rule.rule_id,
                    )
                )
    return found[:100]


def dependants(
    action_id: str, playbooks: Mapping[str, frozenset[str]], rules: list[EnabledRule]
) -> tuple[list[str], list[str]]:
    """The playbooks that run ``action_id`` and the switched-on rules that start one."""
    using = sorted(p for p, actions in playbooks.items() if action_id in actions)
    return using, sorted(r.rule_id for r in rules if r.playbook_id in using)


__all__ = [
    "EnabledRule",
    "PlaybooksUnavailableError",
    "dependants",
    "dependencies",
    "effective_risks",
    "enabled_rules",
    "playbook_actions",
    "shipped_library",
]
