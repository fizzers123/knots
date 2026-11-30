"""The compiled value of an ``sla`` version: policies, assignments, vulnerability days.

``CompiledSla.to_json()`` is what ``config_versions.compiled`` stores and
``compiled_sha256`` hashes, and the form the golden snapshot
(``packages/policy/tests/golden/sla-2026-11.json``) compares byte for byte. Every lookup a
consumer makes goes through this value: :meth:`CompiledSla.policy_for` (the policy a new
work item gets), :meth:`CompiledSla.allowed_policy_ids` (what ``slaPolicyId`` may name),
:meth:`CompiledSla.host_days` and :meth:`CompiledSla.severity_days`.
"""

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Self

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Priority, RiskClass, TicketType
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.tickets import SlaPolicy, SlaTarget
from vibesoar_policy.config.sla.vocabulary import SCHEMA_VERSION


@dataclass(frozen=True)
class Target:
    name: str
    minutes: int
    business_hours: bool = False

    def contract(self) -> SlaTarget:
        return SlaTarget(name=self.name, minutes=self.minutes, business_hours=self.business_hours)


@dataclass(frozen=True)
class Policy:
    id: str
    name: str
    priority: Priority
    targets: tuple[Target, ...]
    pause_states: frozenset[str] = frozenset()

    def contract(self) -> SlaPolicy:
        return SlaPolicy(
            id=self.id,
            name=self.name,
            priority=self.priority,
            targets=[t.contract() for t in self.targets],
        )

    def target(self, name: str) -> Target | None:
        return next((t for t in self.targets if t.name == name), None)


def _frozen[K, V](value: Mapping[K, V]) -> Mapping[K, V]:
    return MappingProxyType(dict(value))


@dataclass(frozen=True)
class CompiledSla:
    policies: Mapping[str, Policy]
    assignments: Mapping[TicketType, Mapping[Priority, str | None]]
    host_days_table: Mapping[Environment, Mapping[ServiceCriticality, int]]
    severity_days_table: Mapping[RiskClass, int]

    def __post_init__(self) -> None:
        object.__setattr__(self, "policies", _frozen(self.policies))
        object.__setattr__(
            self, "assignments", _frozen({t: _frozen(m) for t, m in self.assignments.items()})
        )
        object.__setattr__(
            self,
            "host_days_table",
            _frozen({e: _frozen(m) for e, m in self.host_days_table.items()}),
        )
        object.__setattr__(self, "severity_days_table", _frozen(self.severity_days_table))

    def policy_for(self, ticket_type: TicketType, priority: Priority) -> Policy | None:
        """The policy a new work item of this type and priority gets; ``None``: no SLA."""
        policy_id = self.assignments.get(ticket_type, {}).get(priority)
        return None if policy_id is None else self.policies.get(policy_id)

    def allowed_policy_ids(self, ticket_type: TicketType) -> frozenset[str]:
        """The policies a work item of this type may name explicitly (``slaPolicyId``):
        those its type is assigned at any priority."""
        named = self.assignments.get(ticket_type, {}).values()
        return frozenset(p for p in named if p is not None)

    def host_days(self, environment: Environment, criticality: ServiceCriticality) -> int:
        return self.host_days_table[environment][criticality]

    def strictest(
        self, hosts: Iterable[tuple[Environment, ServiceCriticality]]
    ) -> tuple[Environment, ServiceCriticality, int] | None:
        """The (environment, criticality, days) with the fewest days; ties keep the first."""
        best: tuple[Environment, ServiceCriticality, int] | None = None
        for environment, criticality in hosts:
            days = self.host_days(environment, criticality)
            if best is None or days < best[2]:
                best = (environment, criticality, days)
        return best

    def severity_days(self, severity: RiskClass) -> int:
        return self.severity_days_table[severity]

    def snapshot(self) -> "CompiledSlaSnapshot":
        return CompiledSlaSnapshot(
            schema_version=SCHEMA_VERSION,
            policies={
                p.id: PolicySnapshot(
                    name=p.name,
                    priority=p.priority,
                    targets=[
                        TargetSnapshot(
                            name=t.name, minutes=t.minutes, business_hours=t.business_hours
                        )
                        for t in p.targets
                    ],
                    pause_states=sorted(p.pause_states),
                )
                for p in self.policies.values()
            },
            assignments={t: dict(m.items()) for t, m in self.assignments.items()},
            host_days={e: dict(m.items()) for e, m in self.host_days_table.items()},
            severity_days=dict(self.severity_days_table.items()),
        )

    def to_json(self) -> str:
        """Canonical: keys sorted, two-space indent, ASCII only, one trailing newline."""
        value = json.loads(self.snapshot().model_dump_json())
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def sha256(self) -> str:
        return hashlib.sha256(self.to_json().encode()).hexdigest()

    @classmethod
    def from_snapshot(cls, snapshot: "CompiledSlaSnapshot") -> Self:
        return cls(
            policies={
                pid: Policy(
                    id=pid,
                    name=p.name,
                    priority=p.priority,
                    targets=tuple(Target(t.name, t.minutes, t.business_hours) for t in p.targets),
                    pause_states=frozenset(p.pause_states),
                )
                for pid, p in snapshot.policies.items()
            },
            assignments={t: dict(m.items()) for t, m in snapshot.assignments.items()},
            host_days_table={e: dict(m.items()) for e, m in snapshot.host_days.items()},
            severity_days_table=dict(snapshot.severity_days.items()),
        )


class TargetSnapshot(ContractModel):
    name: str
    minutes: int
    business_hours: bool


class PolicySnapshot(ContractModel):
    name: str
    priority: Priority
    targets: list[TargetSnapshot]
    """In document order."""
    pause_states: list[str]
    """Sorted."""


class CompiledSlaSnapshot(ContractModel):
    """The JSON form of a ``CompiledSla``, validated on load (unknown keys refused)."""

    schema_version: Literal[1]
    policies: dict[str, PolicySnapshot]
    assignments: dict[TicketType, dict[Priority, str | None]]
    host_days: dict[Environment, dict[ServiceCriticality, int]]
    severity_days: dict[RiskClass, int]
