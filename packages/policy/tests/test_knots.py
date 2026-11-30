"""KNOTS rules (KN-003): employee and requester view, involvement, SOC lead, platform admin,
flows, automations, shift handovers, signals and routed approvals."""

from collections.abc import Callable
from dataclasses import replace

import pytest

from vibesoar_contracts.enums import (
    ActivityVisibility,
    Capability,
    Classification,
    RiskClass,
    Role,
    TicketType,
)
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.routes import ROUTES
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
    TicketView,
    activity_visible,
    can,
    clearance,
    comment_visibility,
    involved,
    may_read_source_stats,
    may_read_unlinked_signals,
    read_involvement,
    readable_entity_grants,
    readable_grants,
    signal_resource,
    ticket_view,
)
from vibesoar_policy.engine import ACKNOWLEDGED, RULES
from vibesoar_policy.model import WAITING_FOR_APPROVAL
from vibesoar_policy.routes import ROUTE_ACTIONS

A = Action
INTERNAL, CONFIDENTIAL, CID = (
    Classification.INTERNAL,
    Classification.CONFIDENTIAL,
    Classification.CID,
)


def person(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    level: Classification = CONFIDENTIAL,
    grants: tuple[str, ...] = (),
) -> Actor:
    return Actor(
        user_id=user_id,
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=level,
        grants=frozenset(grants),
    )


JMEIER = person("jmeier", Role.EMPLOYEE, groups=("finance",))
TMEYER = person("tmeyer", Role.EMPLOYEE, groups=("finance",))
DROTH = person("droth", Role.EMPLOYEE, groups=("finance",))
NAMMANN = person("nammann", Role.EMPLOYEE)
RKELLER = person("rkeller", Role.ANALYST_L2, Role.EMPLOYEE, groups=("soc-l2",))
AVOGEL = person("avogel", Role.ANALYST_L1, groups=("soc-l1",))
PFREI = person("pfrei", Role.SOC_LEAD, Role.INCIDENT_RESPONDER, groups=("soc-leads", "soc-l2"))
LEAD2 = person("lead2", Role.SOC_LEAD, groups=("soc-leads",))
ADMIN1 = person("admin1", Role.PLATFORM_ADMIN, level=INTERNAL)
ADMIN2 = person("admin2", Role.PLATFORM_ADMIN, level=INTERNAL)
AUDITOR = person("auditor1", Role.AUDITOR)
RHUBER = person("rhuber", Role.APPROVER, groups=("finance",))


def ticket(
    ticket_id: str = "SEC-RPT-50001",
    *,
    ticket_type: TicketType = TicketType.SECURITY_REPORT,
    group: str = "soc-l1",
    level: Classification = INTERNAL,
    state: str = "new",
    requester_id: str | None = None,
    creator_id: str | None = None,
    requested_for_id: str | None = None,
    step_assignees: tuple[str, ...] = (),
) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id=ticket_id,
        ticket_id=ticket_id,
        ticket_type=ticket_type,
        state=state,
        classification=level,
        assignment_group_id=group,
        requester_id=requester_id,
        creator_id=creator_id,
        requested_for_id=requested_for_id,
        step_assignees=step_assignees,
    )


type Relation = Callable[[Resource, str], Resource]


NAMED_ON: dict[str, Relation] = {
    "requester": lambda r, u: replace(r, requester_id=u),
    "creator": lambda r, u: replace(r, creator_id=u),
    "requested_for": lambda r, u: replace(r, requested_for_id=u),
    "approver": lambda r, u: replace(r, approver_ids=frozenset({u})),
    "assigned_step": lambda r, u: replace(r, step_assignees=(u, "nammann")),
}
NOT_NAMED: dict[str, Relation] = {
    "nothing": lambda r, u: r,
    "someone_else_raised_it": lambda r, u: replace(r, requester_id="tmeyer", creator_id="tmeyer"),
    "mentioned": lambda r, u: replace(r, mentioned_ids=frozenset({u})),
    "watcher": lambda r, u: replace(r, watcher_ids=frozenset({u})),
    "data_owner": lambda r, u: replace(r, data_owner_id=u),
    "assignee": lambda r, u: replace(r, assignee_id=u),
}


@pytest.mark.parametrize("relation", NAMED_ON)
def test_employee_reads_what_they_raised_or_are_named_on(relation: str) -> None:
    item = NAMED_ON[relation](ticket(), "jmeier")
    assert can(JMEIER, A.TICKET_READ, item)
    assert ticket_view(JMEIER, item) is TicketView.REQUESTER


@pytest.mark.parametrize("relation", NOT_NAMED)
@pytest.mark.parametrize("group", ["soc-l1", "finance"])
@pytest.mark.parametrize("ticket_type", list(TicketType))
def test_employee_reads_nothing_else(relation: str, group: str, ticket_type: TicketType) -> None:
    """Acceptance: an employee cannot read anything they did not raise or are not named
    on, whatever its type, even in a team they belong to."""
    item = NOT_NAMED[relation](ticket(ticket_type=ticket_type, group=group), "jmeier")
    for action in (A.TICKET_READ, A.TICKET_WATCH, A.TICKET_COMMENT):
        assert not can(JMEIER, action, item), action
    assert not can(JMEIER, A.SIGNAL_READ, signal_resource("s1", INTERNAL, item))
    assert ticket_view(JMEIER, item) is None


def test_employee_is_capped_at_internal_and_never_reads_cid_masked() -> None:
    cleared = person("jmeier", Role.EMPLOYEE, level=CID)
    assert clearance(cleared) is INTERNAL
    for level in (CONFIDENTIAL, CID):
        own = ticket(level=level, requester_id="jmeier")
        decision = can(cleared, A.TICKET_READ, own)
        assert not decision
        assert decision.reason is Reason.CLASSIFICATION
    assert not can(cleared, A.CID_REVEAL, ticket(level=CID, requester_id="jmeier"))


def test_grants_give_an_employee_nothing() -> None:
    granted = person(
        "jmeier", Role.EMPLOYEE, grants=("ticket:SEC-INC-48213", "device:laptop-zh-0412")
    )
    assert readable_grants(granted) == frozenset()
    assert readable_entity_grants(granted) == frozenset()
    assert not can(granted, A.TICKET_READ, ticket("SEC-INC-48213", ticket_type=TicketType.INCIDENT))


def test_requester_view_shows_requester_entries_and_state_changes_only() -> None:
    view = TicketView.REQUESTER
    assert not activity_visible(view, ActivityVisibility.INTERNAL, state_change=False)
    assert activity_visible(view, ActivityVisibility.INTERNAL, state_change=True)
    assert activity_visible(view, ActivityVisibility.REQUESTER, state_change=False)
    assert activity_visible(TicketView.FULL, ActivityVisibility.INTERNAL, state_change=False)
    assert comment_visibility(view, ActivityVisibility.INTERNAL) is ActivityVisibility.REQUESTER
    assert comment_visibility(TicketView.FULL, ActivityVisibility.INTERNAL) is (
        ActivityVisibility.INTERNAL
    )


def test_employee_comments_only_on_what_they_raised() -> None:
    assert can(JMEIER, A.TICKET_COMMENT, ticket(requester_id="jmeier"))
    assert can(JMEIER, A.TICKET_COMMENT, ticket(requested_for_id="jmeier"))
    assert not can(JMEIER, A.TICKET_COMMENT, NOT_NAMED["watcher"](ticket(), "jmeier"))


@pytest.mark.parametrize(
    "action",
    [
        A.TICKET_CREATE,
        A.TICKET_UPDATE,
        A.TICKET_TRANSITION,
        A.TICKET_ASSIGN,
        A.TICKET_RECLASSIFY,
        A.CID_REVEAL,
        A.ACTION_RUN_REQUEST,
        A.SOURCE_STATS_READ,
        A.FLOW_READ,
        A.AUTOMATION_READ,
        A.SHIFT_HANDOVER_READ,
    ],
)
def test_employee_cannot_work_or_see_operations(action: Action) -> None:
    own = ticket(requester_id="jmeier")
    assert not can(JMEIER, action, own)


@pytest.mark.parametrize("ticket_type", list(TicketType))
def test_portal_creates_only_portal_types(ticket_type: TicketType) -> None:
    decision = can(JMEIER, A.PORTAL_CREATE, ticket(ticket_type=ticket_type))
    portal = {TicketType.SECURITY_REPORT, TicketType.ACCESS_REQUEST, TicketType.FIREWALL_REQUEST}
    assert decision.allowed is (ticket_type in portal)
    if not decision:
        assert decision.reason is Reason.NOT_A_PORTAL_TYPE
    assert not can(AVOGEL, A.PORTAL_CREATE, ticket(ticket_type=ticket_type))


def test_watching_never_bootstraps_read_access() -> None:
    other = ticket(requester_id="tmeyer")
    assert not can(JMEIER, A.TICKET_WATCH, other)
    assert not can(JMEIER, A.TICKET_WATCH, replace(other, watcher_ids=frozenset({"jmeier"})))
    assert can(JMEIER, A.TICKET_WATCH, ticket(requester_id="jmeier"))
    elsewhere = NOT_NAMED["watcher"](ticket(group="network-security"), "avogel")
    assert not can(AVOGEL, A.TICKET_WATCH, elsewhere)
    assert can(AVOGEL, A.TICKET_WATCH, ticket(group="soc-l1"))


def test_employee_role_never_lifts_the_admin_ban() -> None:
    admin = person("admin1", Role.PLATFORM_ADMIN, Role.EMPLOYEE, level=CONFIDENTIAL)
    assert clearance(admin) is INTERNAL
    assert ticket_view(admin, ticket(requester_id="admin1")) is TicketView.REQUESTER
    assert ticket_view(admin, ticket(requester_id="tmeyer")) is None
    assert readable_grants(replace(admin, grants=frozenset({"ticket:SEC-RPT-50001"}))) == (
        frozenset()
    )


def test_staff_with_a_business_role_keep_the_full_view() -> None:
    assert ticket_view(RKELLER, ticket(group="soc-l2")) is TicketView.FULL
    assert ticket_view(RKELLER, ticket(group="iam", requester_id="rkeller")) is TicketView.FULL
    assert ticket_view(RKELLER, ticket(group="iam")) is None


INVOLVEMENT: dict[str, Relation] = {
    "requester": NAMED_ON["requester"],
    "creator": NAMED_ON["creator"],
    "requested_for": NAMED_ON["requested_for"],
    "assignee": NOT_NAMED["assignee"],
    "approver": NAMED_ON["approver"],
    "assigned_step": NAMED_ON["assigned_step"],
    "data_owner": NOT_NAMED["data_owner"],
}
NOTIFY_ONLY: dict[str, Relation] = {
    "watcher": NOT_NAMED["watcher"],
    "mentioned": NOT_NAMED["mentioned"],
}
"""Relations that put a ticket in the ``involved`` list but never grant reading it."""


@pytest.mark.parametrize("relation", INVOLVEMENT)
def test_involvement_lets_business_roles_read(relation: str) -> None:
    """Only the assignee works the ticket (scope ``work``); every other relation only reads."""
    item = INVOLVEMENT[relation](ticket(group="network-security"), "avogel")
    assert can(AVOGEL, A.TICKET_READ, item)
    if relation != "assignee":
        assert not can(AVOGEL, A.TICKET_UPDATE, item)
        assert not can(AVOGEL, A.TICKET_TRANSITION, item)
    assert not can(person("x", Role.ANALYST_L1), A.TICKET_READ, item)


@pytest.mark.parametrize("relation", NOTIFY_ONLY)
def test_watches_and_mentions_never_grant_read_access(relation: str) -> None:
    """Security review M1, L1: a watch is a notification subscription and a mention a
    notification. Neither lets anyone read, comment or watch, at any classification, and
    a watch kept after leaving the team grants nothing."""
    for level in (INTERNAL, CONFIDENTIAL, CID):
        item = NOTIFY_ONLY[relation](ticket(group="network-security", level=level), "avogel")
        cleared = replace(AVOGEL, max_classification=CID)
        for action in (A.TICKET_READ, A.TICKET_WATCH, A.TICKET_COMMENT):
            assert not can(cleared, action, item), (relation, level, action)
        assert involved(cleared, item)
        assert not read_involvement(cleared, item)
    left_the_team = replace(AVOGEL, group_ids=frozenset())
    watched = NOTIFY_ONLY["watcher"](ticket(group="soc-l1"), "avogel")
    assert can(AVOGEL, A.TICKET_READ, watched)
    assert not can(left_the_team, A.TICKET_READ, watched)


def test_employee_with_a_reveal_grant_gets_nothing() -> None:
    """Security review L6: a reveal grant needs a role outside the portal."""
    granted = person("jmeier", Role.EMPLOYEE, grants=("reveal:ticket:SEC-INC-48213",))
    item = ticket("SEC-INC-48213", ticket_type=TicketType.INCIDENT)
    assert readable_grants(granted) == frozenset()
    for action in (A.TICKET_READ, A.CID_REVEAL, A.TICKET_WATCH):
        assert not can(granted, action, item)
    assert ticket_view(granted, item) is None


@pytest.mark.parametrize("relation", ["approver", "assigned_step", "data_owner"])
def test_involvement_never_lifts_the_cap_or_unmasks(relation: str) -> None:
    for level in (CONFIDENTIAL, CID):
        item = INVOLVEMENT[relation](ticket(group="network-security", level=level), "avogel")
        decision = can(replace(AVOGEL, max_classification=INTERNAL), A.TICKET_READ, item)
        assert not decision
        assert decision.reason is Reason.CLASSIFICATION
    cid = INVOLVEMENT[relation](ticket(group="network-security", level=CID), "avogel")
    cleared = replace(AVOGEL, max_classification=CID)
    assert can(cleared, A.TICKET_READ, cid)
    assert not can(cleared, A.CID_REVEAL, cid)


RAW_VIEW_ONLY = {A.BRONZE_RAW_READ}
"""LY-001 (LAYERS L7): the raw Bronze view is for ``analyst_l2`` and ``incident_responder``
only; a SOC lead sees counts and lineage, never a raw payload (LY-012: 403)."""


def test_soc_lead_can_what_analyst_l2_can() -> None:
    for action, scope in RULES[Role.ANALYST_L2].items():
        if action in RAW_VIEW_ONLY:
            assert action not in RULES[Role.SOC_LEAD], action
            continue
        assert action in RULES[Role.SOC_LEAD], action
        if action not in {A.SHIFT_HANDOVER_READ, A.SHIFT_HANDOVER_CREATE}:
            assert RULES[Role.SOC_LEAD][action] in {scope, scope.GLOBAL}, action


def test_soc_lead_reads_flows_and_stats_but_never_changes_flows() -> None:
    flow = Resource(kind=ResourceKind.FLOW, id="defender-normalise")
    assert can(PFREI, A.FLOW_READ, flow)
    assert may_read_source_stats(PFREI)
    for action in (A.FLOW_SYNC, A.FLOW_TOGGLE):
        assert not can(PFREI, action, flow)
    for action in (A.FLOW_DEPLOY, A.FLOW_PROMOTE):
        assert not can(PFREI, action, version(FlowVersionStatus.IN_TEST))


def test_unlinked_signals_are_for_detection_teams_only() -> None:
    """The same role in another team, or without any group, reads linked signals only. SOC
    leads triage without a detection group; auditors and admins never do. A detection group
    does not lift a role without a global ``signal.read`` rule."""
    teams = {
        "soc-l1": Capability.DETECTION,
        "soc-l2": Capability.DETECTION,
        "ueba": Capability.UEBA,
        "network-security": Capability.FIREWALL_POLICY,
    }
    assert may_read_unlinked_signals(AVOGEL, teams)
    assert may_read_unlinked_signals(RKELLER, teams)
    netsec = person("lmeier", Role.ANALYST_L1, groups=("network-security",))
    assert not may_read_unlinked_signals(netsec, teams)
    assert not may_read_unlinked_signals(person("nogroup", Role.ANALYST_L2), teams)
    assert may_read_unlinked_signals(person("ueba1", Role.ANALYST_L1, groups=("ueba",)), teams)
    assert may_read_unlinked_signals(LEAD2, {})
    assert not may_read_unlinked_signals(AUDITOR, teams)
    assert not may_read_unlinked_signals(RHUBER, teams)
    assert not may_read_unlinked_signals(person("emp", Role.EMPLOYEE, groups=("soc-l1",)), teams)


def test_platform_admin_sees_counts_and_rules_but_no_business_data() -> None:
    assert may_read_source_stats(ADMIN1)
    assert not may_read_unlinked_signals(ADMIN1, {})
    rule = automation(requires_approval=False, max_risk=None)
    assert can(ADMIN1, A.AUTOMATION_READ, rule)
    for action in (A.AUTOMATION_ENABLE, A.AUTOMATION_DISABLE):
        assert not can(ADMIN1, action, rule)
    linked = signal_resource("s1", INTERNAL, ticket(requester_id="admin1"))
    assert not can(ADMIN1, A.SIGNAL_READ, linked)
    for action in (A.TICKET_READ, A.SHIFT_HANDOVER_READ):
        kind = ResourceKind.TICKET if action is A.TICKET_READ else ResourceKind.SHIFT_HANDOVER
        assert not can(ADMIN1, action, replace(ticket(), kind=kind))


SHA, NB, TEST = "a" * 40, "b" * 64, "c" * 64
CONFIRMED = Context(
    confirmed_commit_sha=SHA, confirmed_notebook_sha256=NB, confirmed_test_sha256=TEST
)


def version(
    status: FlowVersionStatus,
    *,
    author: str = "admin1",
    passed: bool | None = True,
    run: int = 5,
    failed: int = 0,
    coverage: float | None = 100.0,
    author_is_admin: bool = True,
    contributors: frozenset[str] = frozenset({"admin1"}),
    contributors_are_admins: bool = True,
    deployed_by: str | None = "admin1",
    clean_test_run: bool = True,
) -> Resource:
    return Resource(
        kind=ResourceKind.FLOW_VERSION,
        id="defender-normalise@3",
        flow_version=FlowVersionFacts(
            author_id=author,
            author_is_platform_admin=author_is_admin,
            status=status,
            commit_sha=SHA,
            notebook_sha256=NB,
            test_sha256=TEST,
            test_passed=passed,
            tests_run=run,
            tests_failed=failed,
            coverage_percent=coverage,
            contributor_ids=contributors,
            contributors_are_admins=contributors_are_admins,
            deployed_by=deployed_by,
            clean_test_run=clean_test_run,
        ),
    )


def test_another_admin_promotes() -> None:
    assert can(ADMIN2, A.FLOW_PROMOTE, version(FlowVersionStatus.IN_TEST), CONFIRMED)


@pytest.mark.parametrize("role", list(Role))
def test_nobody_promotes_their_own_flow_version(role: Role) -> None:
    """Acceptance: whatever their roles, the author of a commit never promotes it."""
    author = person("admin1", role, Role.PLATFORM_ADMIN)
    decision = can(author, A.FLOW_PROMOTE, version(FlowVersionStatus.IN_TEST), CONFIRMED)
    assert not decision
    assert decision.reason is Reason.OWN_COMMIT


@pytest.mark.parametrize(
    ("passed", "run", "failed", "coverage"),
    [
        (False, 5, 1, 100.0),
        (True, 5, 0, 99.99),
        (True, 0, 0, 100.0),
        (None, 0, 0, None),
        (True, 5, 0, None),
    ],
)
def test_no_promotion_or_deployment_without_a_passing_full_coverage_report(
    passed: bool | None, run: int, failed: int, coverage: float | None
) -> None:
    """Acceptance: a version without a passing test at 100 % coverage is never promoted."""

    def with_report(status: FlowVersionStatus) -> Resource:
        return version(status, passed=passed, run=run, failed=failed, coverage=coverage)

    promote = can(ADMIN2, A.FLOW_PROMOTE, with_report(FlowVersionStatus.IN_TEST), CONFIRMED)
    assert promote.reason is Reason.TEST_INSUFFICIENT
    deploy = can(ADMIN1, A.FLOW_DEPLOY, with_report(FlowVersionStatus.DRAFT))
    assert deploy.reason is Reason.TEST_INSUFFICIENT


def test_promotion_needs_the_version_in_test_reviewed_hashes_and_an_admin_author() -> None:
    for status in (FlowVersionStatus.TESTED, FlowVersionStatus.IN_PROD, FlowVersionStatus.RETIRED):
        assert can(ADMIN2, A.FLOW_PROMOTE, version(status), CONFIRMED).reason is Reason.NOT_IN_TEST
    in_test = version(FlowVersionStatus.IN_TEST)
    for ctx in (Context(), replace(CONFIRMED, confirmed_test_sha256="d" * 64)):
        assert can(ADMIN2, A.FLOW_PROMOTE, in_test, ctx).reason is Reason.HASH_MISMATCH
    stranger = version(FlowVersionStatus.IN_TEST, author="rkeller", author_is_admin=False)
    assert can(ADMIN2, A.FLOW_PROMOTE, stranger, CONFIRMED).reason is Reason.AUTHOR_NOT_ADMIN


def test_no_contributor_since_prod_and_not_the_deployer_promotes() -> None:
    """Review H1: X writes the flow, Y commits a typo fix: neither X nor Y promotes the
    version Y's commit made; nor does whoever deployed it to TEST."""
    typo_fix = version(
        FlowVersionStatus.IN_TEST, author="admin2", contributors=frozenset({"admin1", "admin2"})
    )
    third = person("admin3", Role.PLATFORM_ADMIN)
    assert can(ADMIN1, A.FLOW_PROMOTE, typo_fix, CONFIRMED).reason is Reason.OWN_COMMIT
    assert can(ADMIN2, A.FLOW_PROMOTE, typo_fix, CONFIRMED).reason is Reason.OWN_COMMIT
    assert can(third, A.FLOW_PROMOTE, typo_fix, CONFIRMED)
    deployed_by_third = version(FlowVersionStatus.IN_TEST, deployed_by="admin3")
    assert can(third, A.FLOW_PROMOTE, deployed_by_third, CONFIRMED).reason is (
        Reason.OWN_DEPLOYMENT
    )
    unmapped = version(FlowVersionStatus.IN_TEST, contributors_are_admins=False)
    assert can(ADMIN2, A.FLOW_PROMOTE, unmapped, CONFIRMED).reason is Reason.AUTHOR_NOT_ADMIN


def test_promotion_needs_a_clean_test_run() -> None:
    """Review M3: the version's last TEST pipeline run succeeded without rejections."""
    dirty = version(FlowVersionStatus.IN_TEST, clean_test_run=False)
    assert can(ADMIN2, A.FLOW_PROMOTE, dirty, CONFIRMED).reason is Reason.TEST_RUN_MISSING


def test_any_admin_deploys_a_tested_version_to_test_and_analysts_cannot() -> None:
    """The author may deploy to TEST, and deploying a retired version is a rollback."""
    tested = version(FlowVersionStatus.TESTED)
    assert can(ADMIN1, A.FLOW_DEPLOY, tested)
    assert can(ADMIN2, A.FLOW_DEPLOY, tested)
    assert can(ADMIN1, A.FLOW_DEPLOY, version(FlowVersionStatus.RETIRED))
    assert can(ADMIN1, A.FLOW_DEPLOY, version(FlowVersionStatus.IN_PROD)).reason is (
        Reason.NOT_DEPLOYABLE
    )
    for analyst in (AVOGEL, RKELLER, PFREI, AUDITOR):
        assert not can(analyst, A.FLOW_DEPLOY, tested)
        assert not can(analyst, A.FLOW_SYNC, Resource(kind=ResourceKind.FLOW))


def test_a_version_without_facts_is_denied() -> None:
    bare = Resource(kind=ResourceKind.FLOW_VERSION)
    assert can(ADMIN2, A.FLOW_PROMOTE, bare, CONFIRMED).reason is Reason.WRONG_RESOURCE
    assert can(ADMIN2, A.FLOW_DEPLOY, bare).reason is Reason.WRONG_RESOURCE


def automation(
    *,
    requires_approval: bool,
    max_risk: RiskClass | None,
    requested_by: str | None = None,
    enabled: bool = False,
) -> Resource:
    return Resource(
        kind=ResourceKind.AUTOMATION_RULE,
        id="isolate-on-ransomware",
        automation=AutomationFacts(
            requires_approval=requires_approval,
            max_risk_class=max_risk,
            enabled=enabled,
            enable_requested_by=requested_by,
        ),
    )


@pytest.mark.parametrize("risk", [RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL])
@pytest.mark.parametrize("flag", [True, False])
def test_enabling_a_risky_automation_needs_a_second_person(risk: RiskClass, flag: bool) -> None:
    first = can(PFREI, A.AUTOMATION_ENABLE, automation(requires_approval=flag, max_risk=risk))
    assert first
    assert first.reason is Reason.ENABLE_REQUESTED
    pending = automation(requires_approval=flag, max_risk=risk, requested_by="pfrei")
    again = can(PFREI, A.AUTOMATION_ENABLE, pending)
    assert not again
    assert again.reason is Reason.SECOND_PERSON_REQUIRED
    second = can(LEAD2, A.AUTOMATION_ENABLE, pending)
    assert second
    assert second.reason is Reason.ALLOWED


def test_a_low_risk_automation_is_enabled_by_one_soc_lead() -> None:
    decision = can(
        PFREI, A.AUTOMATION_ENABLE, automation(requires_approval=False, max_risk=RiskClass.LOW)
    )
    assert decision.reason is Reason.ALLOWED
    on = automation(requires_approval=False, max_risk=None, enabled=True)
    assert can(PFREI, A.AUTOMATION_ENABLE, on).reason is Reason.ALREADY_ENABLED
    assert can(PFREI, A.AUTOMATION_DISABLE, on)
    for other in (AVOGEL, RKELLER, AUDITOR, RHUBER):
        assert not can(
            other, A.AUTOMATION_ENABLE, automation(requires_approval=False, max_risk=None)
        )
    assert not can(PFREI, A.AUTOMATION_ENABLE, Resource(kind=ResourceKind.AUTOMATION_RULE))


def handover(
    author: str | None = "pfrei", team: str = "soc-l2", state: str | None = None
) -> Resource:
    return Resource(
        kind=ResourceKind.SHIFT_HANDOVER,
        id="handover-1",
        assignment_group_id=team,
        creator_id=author,
        state=state,
    )


def test_a_handover_is_acknowledged_by_the_next_shift_not_its_author() -> None:
    """Never by another team."""
    assert can(PFREI, A.SHIFT_HANDOVER_ACKNOWLEDGE, handover()).reason is Reason.OWN_HANDOVER
    assert can(RKELLER, A.SHIFT_HANDOVER_ACKNOWLEDGE, handover())
    assert can(LEAD2, A.SHIFT_HANDOVER_ACKNOWLEDGE, handover())
    assert not can(AVOGEL, A.SHIFT_HANDOVER_ACKNOWLEDGE, handover())
    done = handover(state=ACKNOWLEDGED)
    assert can(RKELLER, A.SHIFT_HANDOVER_ACKNOWLEDGE, done).reason is Reason.ALREADY_DECIDED
    assert not can(RKELLER, A.SHIFT_HANDOVER_ACKNOWLEDGE, handover(author=None))


def test_handovers_are_written_and_read_by_their_team_and_soc_leads() -> None:
    for action in (A.SHIFT_HANDOVER_CREATE, A.SHIFT_HANDOVER_READ):
        assert can(RKELLER, action, handover())
        assert can(LEAD2, action, handover())
        assert not can(AVOGEL, action, handover())
        assert not can(JMEIER, action, handover())
    assert can(AUDITOR, A.SHIFT_HANDOVER_READ, handover())
    assert not can(AUDITOR, A.SHIFT_HANDOVER_CREATE, handover())


def test_unlinked_signals_are_for_detection_roles() -> None:
    teams = {"soc-l1": Capability.DETECTION, "soc-l2": Capability.DETECTION}
    for subject in (AVOGEL, RKELLER, PFREI):
        assert may_read_unlinked_signals(subject, teams)
    for subject in (JMEIER, ADMIN1, AUDITOR, RHUBER):
        assert not may_read_unlinked_signals(subject, teams)


def test_a_linked_signal_follows_its_ticket_and_the_higher_classification() -> None:
    case = ticket("SEC-INC-48213", ticket_type=TicketType.INCIDENT, group="soc-l2")
    assert can(RKELLER, A.SIGNAL_READ, signal_resource("s1", INTERNAL, case))
    assert can(AUDITOR, A.SIGNAL_READ, signal_resource("s1", INTERNAL, case))
    assert not can(AVOGEL, A.SIGNAL_READ, signal_resource("s1", INTERNAL, case))
    secret = signal_resource("s2", CID, case)
    assert secret.classification is CID
    assert not can(RKELLER, A.SIGNAL_READ, secret)
    own = ticket(requester_id="jmeier")
    assert not can(JMEIER, A.SIGNAL_READ, signal_resource("s3", INTERNAL, own))


def access_request(assignees: tuple[str, ...] = ("droth", "nammann")) -> Resource:
    return ticket(
        "ACC-REQ-50002",
        ticket_type=TicketType.ACCESS_REQUEST,
        group="iam",
        state=WAITING_FOR_APPROVAL,
        requester_id="jmeier",
        creator_id="jmeier",
        requested_for_id="tmeyer",
        step_assignees=assignees,
    )


def test_assigned_people_decide_their_steps_in_order() -> None:
    """Routed approvals: the line manager, then the service owner. An approver who was not
    assigned never decides."""
    request = access_request()
    first = can(DROTH, A.TICKET_DECIDE, request)
    assert first
    assert first.step == 1
    assert not can(NAMMANN, A.TICKET_DECIDE, request)
    assert not can(RHUBER, A.TICKET_DECIDE, request)
    done = Context(approvals=(ApprovalRecord(step=1, approver_id="droth", approved=True),))
    second = can(NAMMANN, A.TICKET_DECIDE, request, done)
    assert second
    assert second.step == 2
    assert not can(DROTH, A.TICKET_DECIDE, request, done)


def test_neither_requester_nor_beneficiary_approves() -> None:
    for assignees in (("jmeier", "nammann"), ("tmeyer", "nammann")):
        request = access_request(assignees)
        assert can(JMEIER, A.TICKET_DECIDE, request).reason is Reason.SELF_APPROVAL
        assert can(TMEYER, A.TICKET_DECIDE, request).reason is Reason.SELF_APPROVAL


def test_incomplete_routing_falls_back_to_approvers() -> None:
    for assignees in ((), ("droth",), ("droth", "droth"), ("droth", "")):
        request = access_request(assignees)
        assert can(DROTH, A.TICKET_DECIDE, request).reason is Reason.NOT_ELIGIBLE_APPROVER


def test_assigned_approvers_may_read_the_request() -> None:
    assert ticket_view(NAMMANN, access_request()) is TicketView.REQUESTER


def test_route_actions_name_real_routes() -> None:
    known = {r.operation_id for r in ROUTES}
    assert set(ROUTE_ACTIONS) <= known
    assert len(ROUTE_ACTIONS) > 30
