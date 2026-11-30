"""Routing table: which assignment group gets a new detection ticket.

A rule matches on capability, alert severity and the kind of the alert's primary entity;
an empty criterion matches anything. Rules are checked in order and the first match wins;
without a match the table's default applies. The table is data (``routing.yaml``), so a
bank changes routing without a code change.
"""

from importlib import resources
from typing import Self

import yaml
from pydantic import Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability, Classification, EntityKind, Priority, Topic
from vibesoar_contracts.ids import GroupId, entity_kind_of
from vibesoar_worker.detection.models import Alert, AlertSeverity


class GroupSpec(ContractModel):
    """A group the table routes to. Created if missing, never changed if present."""

    id: GroupId
    name: str = Field(min_length=1, max_length=200)
    capability: Capability
    topic: Topic
    """What the team works on (ADR 0020 U4); named, never derived from the capability."""


class RoutingRule(ContractModel):
    capabilities: list[Capability] = Field(default_factory=list)
    severities: list[AlertSeverity] = Field(default_factory=list)
    entity_kinds: list[EntityKind] = Field(default_factory=list)
    group_id: GroupId
    priority: Priority | None = Field(
        default=None, description="Overrides the priority derived from the severity."
    )
    classification: Classification | None = None

    def matches(self, capability: Capability, severity: AlertSeverity, kind: str | None) -> bool:
        if self.capabilities and capability not in self.capabilities:
            return False
        if self.severities and severity not in self.severities:
            return False
        return not self.entity_kinds or (
            kind is not None and kind in {k.value for k in self.entity_kinds}
        )


class Route(ContractModel):
    group_id: GroupId
    priority: Priority
    classification: Classification
    rule_index: int | None = Field(description="Index of the matching rule, None for default.")


class RoutingTable(ContractModel):
    groups: list[GroupSpec] = Field(min_length=1)
    rules: list[RoutingRule] = Field(default_factory=list)
    default_group_id: GroupId
    default_classification: Classification = Classification.CONFIDENTIAL

    @model_validator(mode="after")
    def _groups_are_declared(self) -> Self:
        declared = {g.id for g in self.groups}
        named = {self.default_group_id} | {r.group_id for r in self.rules}
        missing = sorted(named - declared)
        if missing:
            msg = f"routing names undeclared groups: {', '.join(missing)}"
            raise ValueError(msg)
        return self

    def route(self, alert: Alert) -> Route:
        kind = entity_kind_of(alert.primary_entity_id) if alert.primary_entity_id else None
        for index, rule in enumerate(self.rules):
            if rule.matches(alert.capability, alert.severity, kind):
                return Route(
                    group_id=rule.group_id,
                    priority=rule.priority or alert.priority,
                    classification=rule.classification or self.default_classification,
                    rule_index=index,
                )
        return Route(
            group_id=self.default_group_id,
            priority=alert.priority,
            classification=self.default_classification,
            rule_index=None,
        )


def load_routing(text: str) -> RoutingTable:
    """Parse and validate a routing table in YAML."""
    return RoutingTable.model_validate(yaml.safe_load(text))


def default_routing() -> RoutingTable:
    """The packaged demo table: everything goes to SOC L1, critical alerts to SOC L2."""
    text = resources.files(__package__).joinpath("routing.yaml").read_text(encoding="utf-8")
    return load_routing(text)
