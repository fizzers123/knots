"""The schema of the ``sla`` documents, strict and camelCase (as ``config.schema``).

Enums wherever a value names something (ticket types, priorities, environments,
criticalities, severities): a typo is an error, never ignored. A priority without a policy
is written out as ``null``: a missing key is refused, so "no SLA" is always a reviewed
choice, never an omission.
"""

from typing import Annotated

from pydantic import Field, StringConstraints

from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_contracts.inventory import Environment
from vibesoar_policy.config.schema import DocumentModel
from vibesoar_policy.config.sla.vocabulary import (
    MAX_POLICIES,
    MAX_TARGET_MINUTES,
    MAX_TARGETS,
    MAX_VULNERABILITY_DAYS,
    MIN_VULNERABILITY_DAYS,
)

PolicyId = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
"""``incident-high``: the ``slaPolicyId`` of the work items it applies to."""
ClockName = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
PolicyName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 &()./-]{0,99}$")]
StateName = Annotated[str, StringConstraints(pattern=SLUG_PATTERN)]
Minutes = Annotated[int, Field(ge=1, le=MAX_TARGET_MINUTES)]
Days = Annotated[int, Field(ge=MIN_VULNERABILITY_DAYS, le=MAX_VULNERABILITY_DAYS)]


class TargetDocument(DocumentModel):
    name: ClockName
    minutes: Minutes
    business_hours: bool = False
    """Working days only (Monday to Friday, Europe/Zurich); around the clock otherwise."""


class PolicyDocument(DocumentModel):
    name: PolicyName
    priority: Priority
    targets: list[TargetDocument] = Field(min_length=1, max_length=MAX_TARGETS)
    pause_states: list[StateName] = Field(default_factory=list, max_length=8)
    """States in which the clocks stop running (SLA6: not supported yet, so empty)."""


class PoliciesDocument(DocumentModel):
    schema_version: int
    policies: dict[PolicyId, PolicyDocument] = Field(min_length=1, max_length=MAX_POLICIES)


class PriorityAssignment(DocumentModel):
    """The policy per priority; ``null`` is no SLA. Every priority is written out."""

    critical: PolicyId | None
    high: PolicyId | None
    medium: PolicyId | None
    low: PolicyId | None


class AssignmentsDocument(DocumentModel):
    schema_version: int
    ticket_types: dict[TicketType, PriorityAssignment]


class CriticalityDays(DocumentModel):
    tier0: Days
    tier1: Days
    tier2: Days
    tier3: Days


class SeverityDays(DocumentModel):
    critical: Days
    high: Days
    medium: Days
    low: Days


class VulnerabilityDocument(DocumentModel):
    schema_version: int
    host_days: dict[Environment, CriticalityDays]
    """Per host environment and service criticality; the strictest affected host decides."""
    severity_days: SeverityDays
    """No affected host known (GAPS G4): by the work item's severity."""
