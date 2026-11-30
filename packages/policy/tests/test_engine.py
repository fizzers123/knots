"""Table-driven tests for ``can()``: every role against every action (NFR-04)."""

from dataclasses import replace

import pytest

from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.tags import TagKind
from vibesoar_policy import (
    Action,
    Actor,
    ApprovalRecord,
    AutomationFacts,
    Context,
    FlowVersionFacts,
    Reason,
    Resource,
    ResourceKind,
    RollbackFacts,
    TagFacts,
    TicketScope,
    can,
    clearance,
)
from vibesoar_policy.classification import BUSINESS_ROLES
from vibesoar_policy.engine import ACTION_KINDS, RULES
from vibesoar_policy.model import WAITING_FOR_APPROVAL

GROUP = "soc-l1"
OTHER_GROUP = "network-security"
REQUESTER = "requester1"

A = Action
ANALYST = {
    A.TICKET_READ,
    A.TICKET_CREATE,
    A.TICKET_UPDATE,
    A.TICKET_TRANSITION,
    A.TICKET_ASSIGN,
    A.TICKET_RECLASSIFY,
    A.TICKET_COMMENT,
    A.CID_REVEAL,
    A.ACTION_RUN_REQUEST,
}
HANDOVERS = {A.SHIFT_HANDOVER_READ, A.SHIFT_HANDOVER_CREATE, A.SHIFT_HANDOVER_ACKNOWLEDGE}
ANALYST |= {A.TICKET_WATCH, A.SIGNAL_READ, A.INVENTORY_READ, A.TAG_READ} | HANDOVERS
SENIOR = ANALYST | {A.ACCESS_SESSION_REQUEST, A.ACTION_RUN_DECIDE}
AUTOMATIONS = {A.AUTOMATION_READ, A.AUTOMATION_ENABLE, A.AUTOMATION_DISABLE}
LIVE_LEAD = {A.AUTOMATION_TEST_RUN, A.CANARY_READ, A.TAG_MANAGE}
CONNECTOR_LEAD = {A.CONNECTOR_READ, A.CONNECTOR_MARK_DEGRADED, A.CONNECTOR_EMERGENCY_STOP}
"""CN-001 (K17, K18): a SOC lead reads connectors, marks a version degraded and stops one."""
LAYERS_LEAD = {A.LAYERS_READ, A.FLOW_REPROCESS_APPROVE}
"""LY-001 (ADR 0019): a SOC lead reads the layers and approves reprocessing; no raw view."""
RAW = {A.BRONZE_RAW_READ}
"""LY-001 (LAYERS L7): the raw view, only ``analyst_l2`` and ``incident_responder``."""
SOC_LEAD = SENIOR | AUTOMATIONS | {A.FLOW_READ, A.SOURCE_STATS_READ} | LIVE_LEAD | CONNECTOR_LEAD
"""``analyst_l2`` plus automations, handovers, reading flows and source statistics, and
(LIVE) automation scenario runs, canaries and the team tag catalog."""
NOTEBOOK_LEAD = {
    A.NOTEBOOK_READ,
    A.NOTEBOOK_MARK_DEGRADED,
    A.NOTEBOOK_SOURCE_STOP,
    A.CAPABILITY_READ,
}
"""NB-002 (K18): a SOC lead reads notebooks and capability pages, marks a version degraded
and stops a source; no connection, no switch."""
SOC_LEAD |= LAYERS_LEAD | NOTEBOOK_LEAD
AUDIT_EVIDENCE = {A.FLOW_READ, A.AUTOMATION_READ, A.SHIFT_HANDOVER_READ, A.INVENTORY_READ}
AUDIT_EVIDENCE |= {A.CANARY_READ, A.TAG_READ}
AUDIT_EVIDENCE |= {A.CONNECTOR_READ, A.CONNECTOR_EVIDENCE_READ}
AUDIT_EVIDENCE |= {A.LAYERS_READ}
AUDIT_EVIDENCE |= {A.NOTEBOOK_READ, A.NOTEBOOK_EVIDENCE_READ, A.CAPABILITY_READ}

PLATFORM_CONNECTORS = {
    A.CONNECTOR_READ,
    A.CONNECTOR_SYNC,
    A.CONNECTOR_DEPLOY,
    A.CONNECTOR_TEST_RUN,
    A.CONNECTOR_PROMOTE,
    A.CONNECTOR_ROLLBACK,
    A.CONNECTOR_MARK_DEGRADED,
    A.CONNECTOR_EMERGENCY_STOP,
    A.CONNECTOR_EVIDENCE_READ,
}
"""CN-001: every connector.* action but the owner approval (K5, K17)."""
PLATFORM_LAYERS = {
    A.LAYERS_READ,
    A.FLOW_REPROCESS_REQUEST,
    A.LAYERS_CONFORMANCE_UPLOAD,
    A.LAYERS_BACKEND_ACTIVATE,
    A.LAYERS_BACKEND_DEACTIVATE,
}
"""LY-001: counts, reprocess requests, conformance reports and the backend switch; never
the raw view and never an approval (LAYERS L7, L9, L14)."""
PLATFORM_NOTEBOOKS = {
    A.NOTEBOOK_READ,
    A.NOTEBOOK_SYNC,
    A.NOTEBOOK_DEPLOY,
    A.NOTEBOOK_PROMOTE,
    A.NOTEBOOK_ROLLBACK,
    A.NOTEBOOK_MARK_DEGRADED,
    A.NOTEBOOK_SOURCE_STOP,
    A.NOTEBOOK_EVIDENCE_READ,
    A.CAPABILITY_READ,
    A.CAPABILITY_CONNECTION_READ,
    A.CAPABILITY_EQUIVALENCE_RUN,
    A.CAPABILITY_SWITCH,
}
"""NB-002: every notebook.* action but the owner approval, every capability.* action."""
PLATFORM = {
    A.PLATFORM_READ,
    A.PLATFORM_CONFIGURE,
    A.PLATFORM_DECIDE,
    A.PLATFORM_APPLY,
    A.SOURCE_STATS_READ,
    A.FLOW_READ,
    A.FLOW_SYNC,
    A.FLOW_DEPLOY,
    A.FLOW_PROMOTE,
    A.FLOW_TOGGLE,
    A.AUTOMATION_READ,
    A.FLOW_TEST_RUN,
    A.FLOW_ROLLBACK,
    A.CANARY_READ,
}
PLATFORM |= PLATFORM_CONNECTORS | PLATFORM_LAYERS | PLATFORM_NOTEBOOKS

SUPPRESSION_WORK = {
    A.SUPPRESSION_READ,
    A.SUPPRESSION_CREATE,
    A.SUPPRESSION_RENEW,
    A.SUPPRESSION_END,
    A.SUPPRESSION_FLAG_MATCH,
}
"""FT-030 (ADR 0025 S5): what every SOC analyst does on a ticket of their team."""
SUPPRESSION_PEER = {A.SUPPRESSION_APPROVE}
"""The peer step: ``analyst_l2`` and ``soc_lead`` only, never ``incident_responder`` (Q2)."""
SUPPRESSION_LEAD = {
    A.SUPPRESSION_READ,
    A.SUPPRESSION_APPROVE,
    A.SUPPRESSION_END,
    A.SUPPRESSION_REVIEW,
    A.SUPPRESSION_FLAG_MATCH,
    A.SUPPRESSION_EVIDENCE_READ,
}
"""A SOC lead reads, approves, ends, reviews and flags anywhere, and reads the evidence."""
SUPPRESSION_AUDIT = {A.SUPPRESSION_READ, A.SUPPRESSION_EVIDENCE_READ}

ALLOWED_IN_SCOPE: dict[Role, set[Action]] = {
    Role.ANALYST_L1: ANALYST | SUPPRESSION_WORK,
    Role.ANALYST_L2: SENIOR | RAW | SUPPRESSION_WORK | SUPPRESSION_PEER,
    Role.INCIDENT_RESPONDER: SENIOR | RAW | SUPPRESSION_WORK,
    Role.APPROVER: {
        A.TICKET_READ,
        A.TICKET_CREATE,
        A.TICKET_COMMENT,
        A.TICKET_WATCH,
        A.CID_REVEAL,
        A.TICKET_DECIDE,
        A.TICKET_RECLASSIFY_DECIDE,
        A.ACTION_RUN_DECIDE,
        A.ACCESS_SESSION_DECIDE,
        A.INVENTORY_READ,
        A.TAG_READ,
        A.CONNECTOR_APPROVE_OWNER,
        A.LAYERS_BACKEND_APPROVE_OWNER,
        A.NOTEBOOK_APPROVE_OWNER,
    },
    Role.AUDITOR: {A.TICKET_READ, A.AUDIT_READ, A.AUDIT_EXPORT}
    | AUDIT_EVIDENCE
    | SUPPRESSION_AUDIT,
    Role.PLATFORM_ADMIN: PLATFORM,
    Role.EMPLOYEE: {A.PORTAL_CREATE},
    Role.SOC_LEAD: SOC_LEAD | SUPPRESSION_WORK | SUPPRESSION_LEAD,
    Role.HR_CASE_OFFICER: set(),
    Role.LEGAL_COUNSEL: set(),
}
"""Subject is a member of the resource's assignment group. Group membership gives an
employee nothing: only the portal (ADR 0012). The case roles are unconfigured in the
baseline (AN-020, late roles): nothing at all."""

ALLOWED_OUT_OF_SCOPE: dict[Role, set[Action]] = {
    Role.ANALYST_L1: {A.TICKET_CREATE, A.SIGNAL_READ, A.INVENTORY_READ, A.TAG_READ},
    Role.ANALYST_L2: {
        A.TICKET_CREATE,
        A.ACTION_RUN_DECIDE,
        A.SIGNAL_READ,
        A.INVENTORY_READ,
        A.TAG_READ,
        A.BRONZE_RAW_READ,
    }
    | SUPPRESSION_PEER,
    Role.INCIDENT_RESPONDER: {
        A.TICKET_CREATE,
        A.ACTION_RUN_DECIDE,
        A.SIGNAL_READ,
        A.INVENTORY_READ,
        A.TAG_READ,
        A.BRONZE_RAW_READ,
    },
    Role.APPROVER: {
        A.TICKET_CREATE,
        A.TICKET_DECIDE,
        A.TICKET_RECLASSIFY_DECIDE,
        A.ACTION_RUN_DECIDE,
        A.ACCESS_SESSION_DECIDE,
        A.INVENTORY_READ,
        A.TAG_READ,
        A.CONNECTOR_APPROVE_OWNER,
        A.LAYERS_BACKEND_APPROVE_OWNER,
        A.NOTEBOOK_APPROVE_OWNER,
    },
    Role.AUDITOR: {A.TICKET_READ, A.AUDIT_READ, A.AUDIT_EXPORT}
    | AUDIT_EVIDENCE
    | SUPPRESSION_AUDIT,
    Role.PLATFORM_ADMIN: PLATFORM,
    Role.EMPLOYEE: {A.PORTAL_CREATE},
    Role.SOC_LEAD: {A.TICKET_CREATE, A.ACTION_RUN_DECIDE, A.SIGNAL_READ, A.FLOW_READ}
    | {A.SOURCE_STATS_READ, A.INVENTORY_READ, A.TAG_READ}
    | AUTOMATIONS
    | HANDOVERS
    | LIVE_LEAD
    | CONNECTOR_LEAD
    | LAYERS_LEAD
    | NOTEBOOK_LEAD
    | SUPPRESSION_LEAD,
    Role.HR_CASE_OFFICER: set(),
    Role.LEGAL_COUNSEL: set(),
}
"""Subject has no relation to the resource: only global rules apply."""


def subject(
    role: Role, group: str = GROUP, clearance: Classification = Classification.CID
) -> Actor:
    return Actor(
        user_id="subject1",
        roles=frozenset({role}),
        group_ids=frozenset({group}),
        max_classification=clearance,
    )


TESTED_VERSION = FlowVersionFacts(
    author_id="admin2",
    author_is_platform_admin=True,
    status=FlowVersionStatus.TESTED,
    commit_sha="a" * 40,
    notebook_sha256="b" * 64,
    test_sha256="c" * 64,
    test_passed=True,
    tests_run=4,
    coverage_percent=100.0,
    contributor_ids=frozenset({"admin2"}),
    contributors_are_admins=True,
    clean_test_run=True,
)


def resource_for(action: Action) -> Resource:
    """A representative resource for ``action``, owned by ``GROUP``."""
    match action:
        case A.PORTAL_CREATE:
            return Resource(
                kind=ResourceKind.TICKET,
                ticket_type=TicketType.SECURITY_REPORT,
                assignment_group_id=GROUP,
            )
        case A.SIGNAL_READ:
            return Resource(kind=ResourceKind.SIGNAL, id="signal-1")
        case A.SOURCE_STATS_READ:
            return Resource(kind=ResourceKind.SOURCE_STATS)
        case A.INVENTORY_READ:
            return Resource(kind=ResourceKind.INVENTORY)
        case A.FLOW_READ | A.FLOW_SYNC | A.FLOW_TOGGLE:
            return Resource(kind=ResourceKind.FLOW, id="defender-normalise")
        case A.FLOW_DEPLOY | A.FLOW_TEST_RUN:
            return Resource(kind=ResourceKind.FLOW_VERSION, flow_version=TESTED_VERSION)
        case A.FLOW_ROLLBACK:
            return Resource(
                kind=ResourceKind.FLOW,
                id="defender-normalise",
                rollback=RollbackFacts(
                    prod_version=2, prod_status=FlowVersionStatus.DEGRADED, rollback_version=1
                ),
            )
        case A.CANARY_READ:
            return Resource(kind=ResourceKind.CANARY)
        case (
            A.LEGAL_HOLD_ORDER
            | A.LEGAL_HOLD_READ
            | A.LEGAL_HOLD_TASK
            | A.LEGAL_HOLD_RELEASE_REQUEST
            | A.LEGAL_HOLD_RELEASE_DECIDE
        ):
            return Resource(kind=ResourceKind.LEGAL_HOLD, id="LH-1", state="release_requested")
        case A.CONNECTOR_SYNC | A.CONNECTOR_ROLLBACK | A.CONNECTOR_EMERGENCY_STOP:
            return Resource(kind=ResourceKind.CONNECTOR, id="defender-xdr")
        case (
            A.CONNECTOR_READ
            | A.CONNECTOR_DEPLOY
            | A.CONNECTOR_TEST_RUN
            | A.CONNECTOR_PROMOTE
            | A.CONNECTOR_MARK_DEGRADED
            | A.CONNECTOR_APPROVE_OWNER
            | A.CONNECTOR_EVIDENCE_READ
        ):
            return Resource(kind=ResourceKind.CONNECTOR_VERSION, id="defender-xdr:2")
        case A.LAYERS_READ:
            return Resource(kind=ResourceKind.LAYERS)
        case A.NOTEBOOK_SYNC | A.NOTEBOOK_ROLLBACK:
            return Resource(kind=ResourceKind.NOTEBOOK, id="detection/gold")
        case (
            A.NOTEBOOK_READ
            | A.NOTEBOOK_DEPLOY
            | A.NOTEBOOK_PROMOTE
            | A.NOTEBOOK_MARK_DEGRADED
            | A.NOTEBOOK_APPROVE_OWNER
            | A.NOTEBOOK_EVIDENCE_READ
        ):
            return Resource(kind=ResourceKind.NOTEBOOK_VERSION, id="detection/gold:2")
        case A.NOTEBOOK_SOURCE_STOP | A.CAPABILITY_CONNECTION_READ:
            return Resource(kind=ResourceKind.NOTEBOOK_SOURCE, id="detection/defender-endpoint")
        case A.CAPABILITY_READ | A.CAPABILITY_EQUIVALENCE_RUN | A.CAPABILITY_SWITCH:
            return Resource(kind=ResourceKind.CAPABILITY, id="detection")
        case (
            A.LAYERS_CONFORMANCE_UPLOAD
            | A.LAYERS_BACKEND_ACTIVATE
            | A.LAYERS_BACKEND_DEACTIVATE
            | A.LAYERS_BACKEND_APPROVE_OWNER
        ):
            return Resource(kind=ResourceKind.LAYER_BACKEND, id="databricks")
        case A.BRONZE_RAW_READ:
            return Resource(kind=ResourceKind.BRONZE_ITEM, classification=Classification.CID)
        case A.FLOW_REPROCESS_REQUEST:
            return Resource(kind=ResourceKind.FLOW, id="defender-normalise")
        case A.FLOW_REPROCESS_APPROVE:
            return Resource(kind=ResourceKind.REPROCESS_RUN, requester_id="admin2")
        case A.TAG_READ | A.TAG_MANAGE:
            return Resource(kind=ResourceKind.TAG, tag=TagFacts("third-party", TagKind.TEAM))
        case A.FLOW_PROMOTE:
            return Resource(
                kind=ResourceKind.FLOW_VERSION,
                flow_version=replace(TESTED_VERSION, status=FlowVersionStatus.IN_TEST),
            )
        case A.AUTOMATION_READ | A.AUTOMATION_ENABLE | A.AUTOMATION_DISABLE | A.AUTOMATION_TEST_RUN:
            return Resource(
                kind=ResourceKind.AUTOMATION_RULE,
                id="notify-on-report",
                automation=AutomationFacts(
                    requires_approval=False, max_risk_class=None, enabled=False
                ),
            )
        case A.SHIFT_HANDOVER_READ | A.SHIFT_HANDOVER_CREATE | A.SHIFT_HANDOVER_ACKNOWLEDGE:
            return Resource(
                kind=ResourceKind.SHIFT_HANDOVER, assignment_group_id=GROUP, creator_id="author1"
            )
        case A.TICKET_DECIDE:
            return Resource(
                kind=ResourceKind.TICKET,
                id="SVC-REQ-10001",
                ticket_type=TicketType.SERVICE_REQUEST,
                assignment_group_id=GROUP,
                state=WAITING_FOR_APPROVAL,
                requester_id=REQUESTER,
            )
        case A.ACTION_RUN_REQUEST | A.ACTION_RUN_DECIDE:
            return Resource(
                kind=ResourceKind.ACTION_RUN,
                ticket_id="SEC-INC-48213",
                assignment_group_id=GROUP,
                risk_class=RiskClass.MEDIUM,
                state=WAITING_FOR_APPROVAL,
                requester_id=REQUESTER,
            )
        case A.ACCESS_SESSION_REQUEST | A.ACCESS_SESSION_DECIDE:
            return Resource(
                kind=ResourceKind.ACCESS_SESSION,
                ticket_id="SEC-INC-48213",
                assignment_group_id=GROUP,
                state=WAITING_FOR_APPROVAL,
                requester_id=REQUESTER,
            )
        case A.AUDIT_READ | A.AUDIT_EXPORT:
            return Resource(kind=ResourceKind.AUDIT_LOG)
        case A.TICKET_RECLASSIFY_DECIDE:
            return Resource(
                kind=ResourceKind.TICKET,
                id="SEC-INC-48213",
                ticket_type=TicketType.INCIDENT,
                state=WAITING_FOR_APPROVAL,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id=GROUP,
                requester_id=REQUESTER,
                data_owner_id="subject1",
            )
        case A.PLATFORM_APPLY:
            return Resource(
                kind=ResourceKind.PLATFORM,
                id="change-1",
                state="approved",
                requester_id="admin2",
                creator_id="admin2",
            )
        case A.PLATFORM_READ | A.PLATFORM_CONFIGURE | A.PLATFORM_DECIDE:
            return Resource(
                kind=ResourceKind.PLATFORM,
                id="connector:defender",
                state=WAITING_FOR_APPROVAL,
                requester_id="admin2",
            )
        case _:
            return Resource(
                kind=ResourceKind.TICKET,
                id="SEC-INC-48213",
                ticket_type=TicketType.INCIDENT,
                state="in_progress",
                assignment_group_id=GROUP,
                requester_id=REQUESTER,
            )


def context_for(action: Action) -> Context:
    match action:
        case A.TICKET_RECLASSIFY:
            return Context(new_classification=Classification.CONFIDENTIAL)
        case A.PLATFORM_APPLY:
            return Context(approvals=(ApprovalRecord(step=1, approver_id="admin3", approved=True),))
        case A.FLOW_ROLLBACK:
            return Context(confirmed_from_version=2, confirmed_to_version=1)
        case A.FLOW_PROMOTE:
            return Context(
                confirmed_commit_sha="a" * 40,
                confirmed_notebook_sha256="b" * 64,
                confirmed_test_sha256="c" * 64,
            )
        case _:
            return Context()


MATRIX = [(role, action) for role in Role for action in Action]


@pytest.mark.parametrize(("role", "action"), MATRIX)
def test_role_matrix_in_scope(role: Role, action: Action) -> None:
    decision = can(subject(role), action, resource_for(action), context_for(action))
    assert decision.allowed is (action in ALLOWED_IN_SCOPE[role]), decision.reason


@pytest.mark.parametrize(("role", "action"), MATRIX)
def test_role_matrix_out_of_scope(role: Role, action: Action) -> None:
    decision = can(
        subject(role, group="unrelated"), action, resource_for(action), context_for(action)
    )
    assert decision.allowed is (action in ALLOWED_OUT_OF_SCOPE[role]), decision.reason


def test_every_role_has_a_rule_table_and_every_action_a_resource_kind() -> None:
    assert set(RULES) == set(Role)
    assert set(ACTION_KINDS) == set(Action)


def test_subject_without_roles_is_denied_everything() -> None:
    nobody = Actor(user_id="nobody", roles=frozenset(), group_ids=frozenset({GROUP}))
    for action in Action:
        decision = can(nobody, action, resource_for(action), context_for(action))
        assert not decision
        assert decision.reason is Reason.NO_RULE


@pytest.mark.parametrize("action", list(Action))
def test_wrong_resource_kind_is_denied(action: Action) -> None:
    wrong = next(k for k in ResourceKind if k not in ACTION_KINDS[action])
    all_roles = Actor(user_id="u1", roles=frozenset(Role), group_ids=frozenset({GROUP}))
    decision = can(all_roles, action, Resource(kind=wrong, assignment_group_id=GROUP))
    assert decision.reason is Reason.WRONG_RESOURCE


ME = "subject1"


@pytest.mark.parametrize(
    ("assignee", "requester", "owner", "expected"),
    [
        (ME, None, None, True),
        (None, ME, None, True),
        (None, None, ME, True),
        (None, None, None, False),
    ],
)
def test_l1_read_scope_by_attribute(
    assignee: str | None, requester: str | None, owner: str | None, expected: bool
) -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48213",
        assignment_group_id=OTHER_GROUP,
        assignee_id=assignee,
        requester_id=requester,
        data_owner_id=owner,
    )
    actor = subject(Role.ANALYST_L1, group="unrelated")
    assert can(actor, A.TICKET_READ, ticket).allowed is expected


def test_requester_may_read_but_not_work_the_ticket() -> None:
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48213",
        assignment_group_id=OTHER_GROUP,
        requester_id="subject1",
    )
    actor = subject(Role.ANALYST_L1, group="unrelated")
    assert can(actor, A.TICKET_READ, ticket)
    assert not can(actor, A.TICKET_TRANSITION, ticket)
    assert not can(actor, A.CID_REVEAL, ticket)


LEVELS = list(Classification)
"""The classification levels in order, for classification and need-to-know (NFR-07)."""


@pytest.mark.parametrize(
    "role", [r for r in Role if A.TICKET_READ in RULES[r] and r in BUSINESS_ROLES]
)
@pytest.mark.parametrize("clearance", LEVELS)
@pytest.mark.parametrize("ticket_class", LEVELS)
def test_classification_ceiling_for_every_reading_role(
    role: Role, clearance: Classification, ticket_class: Classification
) -> None:
    """Bug 5 decision: above clearance, a ``cid`` ticket is still read *masked* by the
    members of its assignment group (and auditors); confidential stays hidden."""
    ticket = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48213",
        classification=ticket_class,
        assignment_group_id=GROUP,
    )
    decision = can(subject(role, clearance=clearance), A.TICKET_READ, ticket)
    cleared = LEVELS.index(ticket_class) <= LEVELS.index(clearance)
    masked = not cleared and ticket_class is Classification.CID
    assert decision.allowed is (cleared or masked)
    if masked:
        assert decision.reason is Reason.ALLOWED_MASKED
        assert not can(subject(role, clearance=clearance), A.CID_REVEAL, ticket)
    elif not cleared:
        assert decision.reason is Reason.CLASSIFICATION


CID_TICKET = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-47702",
    ticket_type=TicketType.INCIDENT,
    state="in_progress",
    classification=Classification.CID,
    assignment_group_id=GROUP,
)


def test_platform_admin_cannot_read_cid_ticket_without_grant() -> None:
    admin = Actor(
        user_id="admin1",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        group_ids=frozenset({GROUP}),
        max_classification=Classification.CID,
    )
    assert not can(admin, A.TICKET_READ, CID_TICKET)
    assert not can(admin, A.CID_REVEAL, CID_TICKET)


def test_plain_read_grant_does_not_lift_the_platform_admin_ban() -> None:
    admin = Actor(
        user_id="admin1",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        grants=frozenset({"ticket:SEC-INC-47702"}),
    )
    assert can(admin, A.TICKET_READ, CID_TICKET).reason is Reason.NO_RULE
    assert not can(admin, A.CID_REVEAL, CID_TICKET)


def test_platform_admin_with_reveal_grant_reads_only_that_ticket() -> None:
    """A grant never lets anyone change the ticket."""
    admin = Actor(
        user_id="admin1",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        grants=frozenset({"reveal:ticket:SEC-INC-47702"}),
    )
    decision = can(admin, A.TICKET_READ, CID_TICKET)
    assert decision
    assert decision.reason is Reason.ALLOWED_BY_GRANT
    assert can(admin, A.CID_REVEAL, CID_TICKET)
    other = Resource(
        kind=ResourceKind.TICKET, id="SEC-INC-47703", classification=Classification.CID
    )
    assert not can(admin, A.TICKET_READ, other)
    for action in (A.TICKET_UPDATE, A.TICKET_COMMENT, A.TICKET_RECLASSIFY, A.TICKET_DECIDE):
        assert not can(admin, action, CID_TICKET)


def test_read_grant_reads_masked_for_business_roles() -> None:
    analyst = Actor(
        user_id="avogel",
        roles=frozenset({Role.ANALYST_L1}),
        grants=frozenset({"ticket:SEC-INC-47702"}),
    )
    assert can(analyst, A.TICKET_READ, CID_TICKET).reason is Reason.ALLOWED_BY_GRANT
    assert not can(analyst, A.CID_REVEAL, CID_TICKET)


@pytest.mark.parametrize("grant", ["ticket:SEC-INC-47702", "reveal:ticket:SEC-INC-47702"])
def test_subject_without_roles_gets_nothing_even_with_grants(grant: str) -> None:
    nobody = Actor(
        user_id="nobody",
        roles=frozenset(),
        max_classification=Classification.CID,
        grants=frozenset({grant}),
    )
    for action in (A.TICKET_READ, A.CID_REVEAL):
        assert can(nobody, action, CID_TICKET).reason is Reason.NO_RULE


def test_grant_for_other_kind_of_resource_is_ignored() -> None:
    admin = Actor(
        user_id="admin1",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        grants=frozenset({"reveal:ticket:SEC-INC-47702"}),
    )
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_id="SEC-INC-47702",
        classification=Classification.CID,
        risk_class=RiskClass.LOW,
    )
    assert not can(admin, A.ACTION_RUN_REQUEST, run)


def test_platform_admin_clearance_is_capped_at_internal() -> None:
    admin = Actor(
        user_id="admin1",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        max_classification=Classification.CID,
    )
    assert clearance(admin) is Classification.INTERNAL


def test_auditor_reads_cid_ticket_but_never_unmasked() -> None:
    auditor = subject(Role.AUDITOR, group="unrelated")
    assert can(auditor, A.TICKET_READ, CID_TICKET)
    assert not can(auditor, A.CID_REVEAL, CID_TICKET)


def test_cid_reveal_needs_cid_clearance_even_on_lower_ticket() -> None:
    analyst = subject(Role.ANALYST_L2, clearance=Classification.CONFIDENTIAL)
    ticket = Resource(kind=ResourceKind.TICKET, id="SEC-INC-48213", assignment_group_id=GROUP)
    assert can(analyst, A.TICKET_READ, ticket)
    decision = can(analyst, A.CID_REVEAL, ticket)
    assert decision.reason is Reason.CLASSIFICATION


def test_action_run_inherits_ticket_classification() -> None:
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_id="SEC-INC-47702",
        classification=Classification.CID,
        assignment_group_id=GROUP,
        risk_class=RiskClass.LOW,
    )
    analyst = subject(Role.ANALYST_L2, clearance=Classification.CONFIDENTIAL)
    assert can(analyst, A.ACTION_RUN_REQUEST, run).reason is Reason.CLASSIFICATION


REQUEST_CEILING: dict[Role, set[RiskClass]] = {
    Role.ANALYST_L1: {RiskClass.LOW, RiskClass.MEDIUM},
    Role.ANALYST_L2: {RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH},
    Role.INCIDENT_RESPONDER: set(RiskClass),
    Role.APPROVER: set(),
    Role.AUDITOR: set(),
    Role.PLATFORM_ADMIN: set(),
    Role.EMPLOYEE: set(),
    Role.SOC_LEAD: {RiskClass.LOW, RiskClass.MEDIUM, RiskClass.HIGH},
    Role.HR_CASE_OFFICER: set(),
    Role.LEGAL_COUNSEL: set(),
}


@pytest.mark.parametrize("risk", list(RiskClass))
@pytest.mark.parametrize("role", list(Role))
def test_action_request_by_role_and_risk_class(role: Role, risk: RiskClass) -> None:
    run = Resource(kind=ResourceKind.ACTION_RUN, assignment_group_id=GROUP, risk_class=risk)
    decision = can(subject(role), A.ACTION_RUN_REQUEST, run)
    assert decision.allowed is (risk in REQUEST_CEILING[role])
    if role in {Role.ANALYST_L1, Role.ANALYST_L2} and not decision:
        assert decision.reason is Reason.RISK_TOO_HIGH


def test_action_request_without_risk_class_is_denied() -> None:
    run = Resource(kind=ResourceKind.ACTION_RUN, assignment_group_id=GROUP)
    assert not can(subject(Role.INCIDENT_RESPONDER), A.ACTION_RUN_REQUEST, run)


def test_combined_roles_use_the_strongest_matching_rule() -> None:
    actor = Actor(
        user_id="subject1",
        roles=frozenset({Role.ANALYST_L1, Role.INCIDENT_RESPONDER}),
        group_ids=frozenset({GROUP}),
    )
    run = Resource(
        kind=ResourceKind.ACTION_RUN, assignment_group_id=GROUP, risk_class=RiskClass.CRITICAL
    )
    assert can(actor, A.ACTION_RUN_REQUEST, run)


def _cid_ticket(
    *,
    assignee_id: str | None = None,
    creator_id: str | None = None,
    requester_id: str | None = None,
) -> Resource:
    """A ``cid`` ticket for the masked read (bug 5)."""
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-47702",
        ticket_type=TicketType.INCIDENT,
        state="in_progress",
        classification=Classification.CID,
        assignment_group_id="soc-l2",
        assignee_id=assignee_id,
        creator_id=creator_id,
        requester_id=requester_id,
    )


def _person(role: Role, group: str = "soc-l1", user: str = "avogel") -> Actor:
    return Actor(
        user_id=user,
        roles=frozenset({role}),
        group_ids=frozenset({group}),
        max_classification=Classification.CONFIDENTIAL,
    )


@pytest.mark.parametrize(
    ("actor", "ticket"),
    [
        (_person(Role.ANALYST_L2, group="soc-l2", user="rkeller"), _cid_ticket()),
        (_person(Role.ANALYST_L1), _cid_ticket(assignee_id="avogel")),
        (_person(Role.ANALYST_L1), _cid_ticket(creator_id="avogel")),
        (_person(Role.ANALYST_L1), _cid_ticket(requester_id="avogel")),
        (_person(Role.AUDITOR, group="internal-audit", user="auditor1"), _cid_ticket()),
    ],
)
def test_cid_ticket_is_read_masked_by_its_people_and_auditors(
    actor: Actor, ticket: Resource
) -> None:
    decision = can(actor, A.TICKET_READ, ticket)
    assert decision.reason is Reason.ALLOWED_MASKED
    assert not can(actor, A.CID_REVEAL, ticket)
    for action in (A.TICKET_COMMENT, A.TICKET_UPDATE, A.TICKET_TRANSITION):
        assert not can(actor, action, ticket)


def test_cid_ticket_stays_hidden_from_everyone_else() -> None:
    outsider = _person(Role.ANALYST_L1)
    assert can(outsider, A.TICKET_READ, _cid_ticket()).reason is Reason.CLASSIFICATION
    approver = _person(Role.APPROVER, group="network-security", user="msteiner")
    assert not can(approver, A.TICKET_READ, _cid_ticket())


def test_platform_admin_still_sees_no_cid_ticket() -> None:
    for admin in (
        _person(Role.PLATFORM_ADMIN, group="soc-l2", user="admin1"),
        _person(Role.PLATFORM_ADMIN, group="platform", user="admin1"),
    ):
        ticket = _cid_ticket(assignee_id="admin1", creator_id="admin1")
        assert not can(admin, A.TICKET_READ, ticket)
        assert not can(admin, A.CID_REVEAL, ticket)


def test_only_a_reveal_grant_unmasks_a_masked_reader() -> None:
    reader = _person(Role.ANALYST_L2, group="soc-l2", user="rkeller")
    granted = Actor(
        user_id=reader.user_id,
        roles=reader.roles,
        group_ids=reader.group_ids,
        max_classification=reader.max_classification,
        grants=frozenset({"reveal:ticket:SEC-INC-47702"}),
    )
    assert not can(reader, A.CID_REVEAL, _cid_ticket())
    assert can(granted, A.CID_REVEAL, _cid_ticket()).reason is Reason.ALLOWED_BY_GRANT


def test_masked_read_is_for_tickets_only() -> None:
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_id="SEC-INC-47702",
        classification=Classification.CID,
        assignment_group_id="soc-l2",
        risk_class=RiskClass.LOW,
    )
    reader = _person(Role.ANALYST_L2, group="soc-l2", user="rkeller")
    assert can(reader, A.ACTION_RUN_REQUEST, run).reason is Reason.CLASSIFICATION


INCIDENT_WORK = TicketScope(assignment_group_id="soc-l2", assignee_id="rkeller")
"""The provenance trail (bug 3). GP-009 changed the subject of these tests: firewall
tickets are read by the SOC with scope ``global`` now (``test_soc_firewall_read.py``), so
the trail is shown on an identity request, which keeps it (an access request behind a group
membership). The assertions are the same as before."""


def _request(
    classification: Classification = Classification.INTERNAL,
    links: tuple[TicketScope, ...] = (INCIDENT_WORK,),
) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="ACC-REQ-47410",
        ticket_type=TicketType.ACCESS_REQUEST,
        state="closed",
        classification=classification,
        assignment_group_id="identity-management",
        requester_id="rhuber",
        provenance_links=links,
    )


@pytest.mark.parametrize("role", [Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER])
def test_analyst_reads_the_internal_request_behind_a_rule_of_their_ticket(role: Role) -> None:
    """Reading only: the request is not the analyst's work."""
    analyst = Actor(
        user_id="someone",
        roles=frozenset({role}),
        group_ids=frozenset({"soc-l2"}),
        max_classification=Classification.CONFIDENTIAL,
    )
    assert can(analyst, A.TICKET_READ, _request())
    for action in (A.TICKET_COMMENT, A.TICKET_UPDATE, A.TICKET_TRANSITION, A.CID_REVEAL):
        assert not can(analyst, action, _request())


def test_provenance_trail_needs_work_on_the_linking_ticket() -> None:
    by_assignee = Actor(
        user_id="rkeller",
        roles=frozenset({Role.ANALYST_L2}),
        max_classification=Classification.CONFIDENTIAL,
    )
    outsider = Actor(
        user_id="avogel",
        roles=frozenset({Role.ANALYST_L1}),
        group_ids=frozenset({"soc-l1"}),
        max_classification=Classification.CONFIDENTIAL,
    )
    assert can(by_assignee, A.TICKET_READ, _request())
    assert can(outsider, A.TICKET_READ, _request()).reason is Reason.OUT_OF_SCOPE
    assert not can(by_assignee, A.TICKET_READ, _request(links=()))


@pytest.mark.parametrize("classification", [Classification.CONFIDENTIAL, Classification.CID])
def test_provenance_trail_is_for_internal_requests_only(classification: Classification) -> None:
    analyst = Actor(
        user_id="rkeller",
        roles=frozenset({Role.ANALYST_L2}),
        group_ids=frozenset({"soc-l2"}),
        max_classification=Classification.CID,
    )
    assert not can(analyst, A.TICKET_READ, _request(classification))


def test_provenance_trail_never_reaches_platform_admins() -> None:
    admin = Actor(
        user_id="admin1",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        group_ids=frozenset({"soc-l2"}),
    )
    assert can(admin, A.TICKET_READ, _request()).reason is Reason.NO_RULE
