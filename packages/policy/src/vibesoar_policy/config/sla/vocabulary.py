"""What code fixes for the ``sla`` domain: no document changes these.

- **Clock semantics** (``CLOCK_MET_STATES``): which states stop a named clock. Any other
  clock (for example ``analyst-review``) stops when the work item leaves its initial state.
- **The regulatory ceiling** (SLA3): FINMA (Circular 2023/1), the Swiss ISG (BACS) and DORA
  ask for the initial report of a severe incident within 24 hours of discovery
  (``packages/compliance/.../regimes/*.yaml``, the earliest ``discovered`` deadline). A bank
  cannot report what it has not assessed, so the assessment clock (``analyst-review``) of a
  critical or high incident runs around the clock and is never longer than that.
- **Working days**: Monday to Friday in Europe/Zurich, whole days, no public holidays
  (``vibesoar_api.tickets.sla``). ``upper_bound_minutes`` is the longest wall-clock time a
  target of working minutes can take, so targets of both kinds can be compared.
"""

from typing import Final

from vibesoar_contracts.enums import Priority, RiskClass, TicketType
from vibesoar_contracts.inventory import Environment, ServiceCriticality

DOMAIN: Final = "sla"
SCHEMA_VERSION: Final = 1
DOCUMENTS: Final = ("assignments", "policies", "vulnerability")

MAX_TARGET_MINUTES: Final = 365 * 24 * 60
MIN_VULNERABILITY_DAYS: Final = 1
MAX_VULNERABILITY_DAYS: Final = 365
"""The bounds the vulnerability decision applies to a proposed time (``decision_spec``)."""
OPTIONAL_TYPES: Final = frozenset({TicketType.DATA_BREACH, TicketType.INSIDER_CASE})
"""Ticket types added after SLA version 1 (AN-010: ``data_breach``; AN-020:
``insider_case``). SLA1 does not require a policy for them, so version 1 stays byte for
byte; a later version may assign one. A breach's clocks are the regimes' deadlines
(``compliance``, ADR 0028 PD5); an insider case's are its review date and retention (the
``insider`` domain, ADR 0029 IR6)."""
REQUIRED_TYPES: Final = tuple(t for t in TicketType if t not in OPTIONAL_TYPES)
"""The ticket types SLA1 requires a policy for, in ``TicketType`` order."""
MAX_POLICIES: Final = 256
MAX_TARGETS: Final = 16

CLOCK_MET_STATES: Final[dict[str, frozenset[str]]] = {
    "containment": frozenset({"contained", "eradication", "recovery", "resolved"}),
    "resolution": frozenset({"resolved", "implemented", "closed", "rejected"}),
}
"""States that stop a clock. Any other clock stops as soon as the work item leaves its
initial state."""

ASSESSMENT_TARGET: Final = "analyst-review"
REGULATORY_ASSESSMENT_MINUTES: Final = 24 * 60
"""The earliest initial report of FINMA, ISG and DORA: 24 h after discovery."""
REGULATORY_TYPES: Final = frozenset({TicketType.INCIDENT})
REGULATORY_PRIORITIES: Final = frozenset({Priority.CRITICAL, Priority.HIGH})

PRIORITY_ORDER: Final = (Priority.CRITICAL, Priority.HIGH, Priority.MEDIUM, Priority.LOW)
"""Most urgent first (SLA4)."""
ENVIRONMENT_ORDER: Final = (Environment.PROD, Environment.TEST, Environment.DEV)
CRITICALITY_ORDER: Final = (
    ServiceCriticality.TIER0,
    ServiceCriticality.TIER1,
    ServiceCriticality.TIER2,
    ServiceCriticality.TIER3,
)
SEVERITY_ORDER: Final = (RiskClass.CRITICAL, RiskClass.HIGH, RiskClass.MEDIUM, RiskClass.LOW)
"""Most critical first (SLA5)."""

WORKING_DAY_MINUTES: Final = 24 * 60
WORKING_WEEK_MINUTES: Final = 5 * WORKING_DAY_MINUTES
WEEKEND_MINUTES: Final = 2 * WORKING_DAY_MINUTES


def upper_bound_minutes(minutes: int, business_hours: bool) -> int:
    """The longest wall-clock time of a target: itself around the clock; for working
    minutes, every weekend it can span on top (one more than the full working weeks)."""
    if not business_hours:
        return minutes
    return minutes + WEEKEND_MINUTES * (minutes // WORKING_WEEK_MINUTES + 1)


def at_most(minutes: int, business_hours: bool, ceiling: int, ceiling_business: bool) -> bool:
    """Whether a target never takes longer than the ceiling, whenever it starts. The same
    minutes around the clock are never longer than as working minutes."""
    if business_hours == ceiling_business or not business_hours:
        return minutes <= ceiling
    return upper_bound_minutes(minutes, business_hours=True) <= ceiling
