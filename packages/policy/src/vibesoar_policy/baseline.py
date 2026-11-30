"""``BASELINE``: the rule tables as the shipped baseline document says (CF-010, CF-011).

CF-010 moved every table verbatim from ``engine``, ``four_eyes``, ``roles``, ``jit`` and
``need_to_know`` into one ``PolicySet``. CF-011 cut over (ADR 0017 section 4, step 5): the
Python literal tables are gone, and ``BASELINE`` is the compiled baseline document
``config/baseline/rbac/*.yaml`` (``vibesoar_policy.config.compiler.compile_baseline``).
A baseline that does not compile, or breaks a guardrail, stops the import: nothing runs
on rules that cannot be verified (G16).

The module names (``RULES``, ``ROLE_MAX_RISK`` and the rest) stay aliases of the fields
of ``BASELINE``. Decision code never reads those aliases: it reads
``active.active_policy()``, which is ``BASELINE`` unless a caller passed another
``PolicySet`` with ``active.use_policy()`` (a lint ban in the ``Makefile``).

The golden snapshot ``packages/policy/tests/golden/policy-2026-11.json`` is the canonical
JSON of the tables as they were in code. ``BASELINE.to_json()`` equals it byte for byte:
the record that moving the rules into configuration changed nothing.

What stays here is vocabulary, not tables: role sets and approval steps that name what a
step or a type is (the labels of ``four_eyes``, GP-009's types).
"""

from vibesoar_contracts.enums import Role, TicketType
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.config.vocabulary import SOD_BUSINESS_ROLES as SOD_BUSINESS_ROLES
from vibesoar_policy.policy_set import (
    ApprovalRequirement,
    ApprovalStep,
    ApproverScope,
)

SOC_ROLES = frozenset({Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD})
"""The roles of the security operations centre."""

FIREWALL_TICKET_TYPES = frozenset(
    {TicketType.FIREWALL_REQUEST, TicketType.FIREWALL_CHANGE, TicketType.RULE_RECERTIFICATION}
)
"""The change records of the firewall rule base (``FW-REQ``, ``FW-CHG``, ``FW-RCT``)."""

APPROVER_ROLES = frozenset({Role.APPROVER})
RESPONDER_OR_APPROVER_ROLES = frozenset({Role.INCIDENT_RESPONDER, Role.APPROVER})
SENIOR_ROLES = frozenset({Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD, Role.APPROVER})
PLATFORM_ADMIN_ROLES = frozenset({Role.PLATFORM_ADMIN})

NONE = ApprovalRequirement(steps=())

OWNER_STEP = ApprovalStep(APPROVER_ROLES, ApproverScope.DATA_OWNER)
TEAM_STEP = ApprovalStep(APPROVER_ROLES, ApproverScope.ASSIGNMENT_GROUP)
ANY_APPROVER_STEP = ApprovalStep(APPROVER_ROLES)
ASSIGNED_STEP = ApprovalStep(frozenset({Role.EMPLOYEE, Role.APPROVER}), ApproverScope.ASSIGNED)

BASELINE = compile_baseline().policy
"""Today's rules, one frozen value, compiled from the shipped document.
``active.active_policy()`` defaults to it."""
