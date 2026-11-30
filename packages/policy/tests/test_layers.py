"""The rules of the layers (LY-001, ADR 0019): raw view, reprocessing, backends, recorded
shadow runs. Pure functions; every refusal is tested."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_contracts.layers import ConformanceEnvironment, LayersRefusal, ReprocessStatus
from vibesoar_contracts.routes import ROUTES
from vibesoar_policy import Action, Actor, Resource, ResourceKind
from vibesoar_policy.content_tests import recorded_window_counts, shadow_check
from vibesoar_policy.engine import RULES
from vibesoar_policy.layers import (
    AUDITED,
    LAYER_ACTIONS,
    LAYER_ROUTE_ACTIONS,
    BackendFacts,
    BronzeItemFacts,
    ConformanceReportFacts,
    OwnerApprovalFacts,
    ReprocessFacts,
    backend_activation_allowed,
    backend_owner_approval_allowed,
    deactivate_allowed,
    raw_read_allowed,
    reprocess_allowed,
    reprocess_request_allowed,
)
from vibesoar_policy.model import ContentTestFacts, ShadowRunFacts

R = LayersRefusal
GROUP = "soc-l2"
NOW = datetime(2026, 11, 2, 12, 0, tzinfo=UTC)
CONFIG = "c" * 64


def person(
    *roles: Role,
    user_id: str = "rkeller",
    groups: frozenset[str] = frozenset({GROUP}),
    clearance: Classification = Classification.CID,
) -> Actor:
    return Actor(
        user_id=user_id, roles=frozenset(roles), group_ids=groups, max_classification=clearance
    )


def ticket(classification: Classification = Classification.CONFIDENTIAL) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48213",
        ticket_type=TicketType.INCIDENT,
        state="contained",
        classification=classification,
        assignment_group_id=GROUP,
    )


LINKED = BronzeItemFacts(classification=Classification.CONFIDENTIAL, ticket=ticket())
UNLINKED = BronzeItemFacts(classification=Classification.CONFIDENTIAL)


@pytest.mark.parametrize("role", [Role.ANALYST_L2, Role.INCIDENT_RESPONDER])
def test_the_two_raw_roles_read_a_linked_item_of_a_work_item_they_read(role: Role) -> None:
    """The raw view (LAYERS L7)."""
    assert raw_read_allowed(person(role), LINKED)


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("classification", list(Classification))
def test_an_unlinked_item_is_never_readable(role: Role, classification: Classification) -> None:
    item = BronzeItemFacts(classification=classification)
    decision = raw_read_allowed(person(role), item)
    assert not decision


@pytest.mark.parametrize("excluded", [Role.PLATFORM_ADMIN, Role.AUDITOR])
@pytest.mark.parametrize("extra", [None, Role.ANALYST_L2, Role.INCIDENT_RESPONDER])
@pytest.mark.parametrize("classification", list(Classification))
def test_platform_admin_and_auditor_never_read_a_raw_item(
    excluded: Role, extra: Role | None, classification: Classification
) -> None:
    roles = (excluded,) if extra is None else (excluded, extra)
    item = BronzeItemFacts(classification=classification, ticket=ticket(classification))
    assert raw_read_allowed(person(*roles), item).refusal is R.ROLE_EXCLUDED


@pytest.mark.parametrize("role", [Role.ANALYST_L1, Role.SOC_LEAD, Role.APPROVER, Role.EMPLOYEE])
def test_other_roles_have_no_rule(role: Role) -> None:
    assert raw_read_allowed(person(role), LINKED).refusal is R.NO_RULE


def test_a_work_item_the_caller_does_not_read_is_not_linked_for_them() -> None:
    outsider = person(Role.ANALYST_L2, groups=frozenset({"network-security"}))
    assert raw_read_allowed(outsider, LINKED).refusal is R.NOT_LINKED


def test_the_higher_classification_needs_clearance() -> None:
    cid_item = BronzeItemFacts(classification=Classification.CID, ticket=ticket())
    analyst = person(Role.ANALYST_L2, clearance=Classification.CONFIDENTIAL)
    assert raw_read_allowed(analyst, cid_item).refusal is R.CLASSIFICATION
    assert raw_read_allowed(person(Role.ANALYST_L2), cid_item)


def test_a_masked_read_of_a_cid_work_item_is_not_a_full_read() -> None:
    item = BronzeItemFacts(
        classification=Classification.CONFIDENTIAL, ticket=ticket(Classification.CID)
    )
    analyst = person(Role.ANALYST_L2, clearance=Classification.CONFIDENTIAL)
    assert raw_read_allowed(analyst, item).refusal is R.NOT_LINKED


def test_a_canary_work_item_gives_no_raw_view() -> None:
    item = replace(LINKED, ticket=replace(ticket(), canary_item=True))
    assert raw_read_allowed(person(Role.INCIDENT_RESPONDER), item).refusal is R.NOT_LINKED


def test_a_resource_of_another_kind_is_not_a_link() -> None:
    item = replace(LINKED, ticket=Resource(kind=ResourceKind.SIGNAL, assignment_group_id=GROUP))
    assert raw_read_allowed(person(Role.ANALYST_L2), item).refusal is R.NOT_LINKED


ADMIN = person(Role.PLATFORM_ADMIN, user_id="admin1", groups=frozenset())
OTHER_ADMIN = person(Role.PLATFORM_ADMIN, user_id="admin2", groups=frozenset())
LEAD = person(Role.SOC_LEAD, user_id="sbrunner")
JUSTIFICATION = "The vendor renamed the severity field; bank change CHG-48292."
ACTIVATION = "Lakehouse copy for the SOC; outsourcing assessment in bank change CHG-48293."
REQUEST = ReprocessFacts(
    prod_version=4,
    rejecting_versions=frozenset({3}),
    window_from=NOW - timedelta(days=6),
    window_to=NOW - timedelta(days=1),
    now=NOW,
    retention_days=14,
    justification=JUSTIFICATION,
)
"""A reprocessing request (LAYERS L9)."""
PENDING = replace(
    REQUEST, requested_by="admin1", requested_version=4, status=ReprocessStatus.REQUESTED
)


def test_a_platform_admin_requests_reprocessing_after_the_fix() -> None:
    assert reprocess_request_allowed(ADMIN, REQUEST, named_version=4)


@pytest.mark.parametrize(
    ("facts", "named", "refusal"),
    [
        (replace(REQUEST, prod_version=3), 3, R.PROD_NOT_NEWER),
        (replace(REQUEST, rejecting_versions=frozenset({3, 4})), 4, R.PROD_NOT_NEWER),
        (replace(REQUEST, rejecting_versions=frozenset()), 4, R.PROD_NOT_NEWER),
        (REQUEST, 3, R.PROD_CHANGED),
        (replace(REQUEST, prod_version=None), 4, R.PROD_CHANGED),
        (replace(REQUEST, window_from=NOW - timedelta(days=15)), 4, R.WINDOW_OUTSIDE_RETENTION),
        (replace(REQUEST, window_to=NOW + timedelta(hours=1)), 4, R.WINDOW_OUTSIDE_RETENTION),
        (replace(REQUEST, window_from=REQUEST.window_to), 4, R.WINDOW_OUTSIDE_RETENTION),
        (replace(REQUEST, justification=None), 4, R.JUSTIFICATION_MISSING),
        (replace(REQUEST, justification="Too short."), 4, R.JUSTIFICATION_MISSING),
        (replace(REQUEST, justification="a\tb" * 10), 4, R.JUSTIFICATION_MISSING),
    ],
)
def test_a_reprocess_request_is_refused(
    facts: ReprocessFacts, named: int, refusal: LayersRefusal
) -> None:
    assert reprocess_request_allowed(ADMIN, facts, named_version=named).refusal is refusal


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.PLATFORM_ADMIN])
def test_only_a_platform_admin_requests(role: Role) -> None:
    assert reprocess_request_allowed(person(role), REQUEST, named_version=4).refusal is R.NO_RULE


def test_a_soc_lead_who_is_not_the_requester_approves() -> None:
    assert reprocess_allowed("admin1", LEAD, PENDING, named_version=4)


def test_the_requester_cannot_approve_their_reprocess() -> None:
    requester_lead = person(Role.SOC_LEAD, user_id="admin1")
    decision = reprocess_allowed("admin1", requester_lead, PENDING, named_version=4)
    assert decision.refusal is R.OWN_REQUEST
    both = person(Role.SOC_LEAD, Role.PLATFORM_ADMIN, user_id="admin1")
    assert reprocess_allowed("admin1", both, PENDING, named_version=4).refusal is R.OWN_REQUEST


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.SOC_LEAD])
def test_only_a_soc_lead_approves(role: Role) -> None:
    other = person(role, user_id="someone")
    assert reprocess_allowed("admin1", other, PENDING, named_version=4).refusal is R.NO_RULE


@pytest.mark.parametrize(
    ("facts", "named", "refusal"),
    [
        (replace(PENDING, status=ReprocessStatus.APPROVED), 4, R.NOT_REQUESTED),
        (replace(PENDING, status=None), 4, R.NOT_REQUESTED),
        (replace(PENDING, prod_version=5), 4, R.PROD_CHANGED),
        (PENDING, 5, R.PROD_CHANGED),
        (replace(PENDING, now=NOW + timedelta(days=10)), 4, R.WINDOW_OUTSIDE_RETENTION),
        (replace(PENDING, justification=None), 4, R.JUSTIFICATION_MISSING),
    ],
)
def test_an_approval_is_refused(facts: ReprocessFacts, named: int, refusal: LayersRefusal) -> None:
    assert reprocess_allowed("admin1", LEAD, facts, named_version=named).refusal is refusal


REPORT = ConformanceReportFacts(
    report_id="r-1",
    backend_id="databricks",
    adapter_version="1.0.0",
    configuration_sha256=CONFIG,
    environment=ConformanceEnvironment.DEPLOYMENT,
    passed=True,
    signature_verified=True,
    uploaded_by="admin1",
)
"""A conformance report of a layer backend (LAYERS L14, LG11)."""
APPROVAL = OwnerApprovalFacts(
    approval_id="a-1", approver_id="lmeier", report_id="r-1", configuration_sha256=CONFIG
)
OWNER = person(Role.APPROVER, user_id="lmeier", groups=frozenset({"ciso-office"}))
BACKEND = BackendFacts(
    backend_id="databricks",
    adapter_version="1.0.0",
    configuration_sha256=CONFIG,
    instance_id="databricks-lakehouse",
    owner_group="ciso-office",
    report=REPORT,
    owner_approval=APPROVAL,
    justification=ACTIVATION,
    outsourcing_assessment=True,
)


def test_a_second_admin_activates_with_every_piece_of_evidence() -> None:
    assert backend_activation_allowed(OTHER_ADMIN, BACKEND)


@pytest.mark.parametrize(
    ("facts", "refusal"),
    [
        (replace(BACKEND, report=None), R.REPORT_MISSING),
        (replace(BACKEND, report=replace(REPORT, adapter_version="1.0.1")), R.REPORT_MISMATCH),
        (
            replace(BACKEND, report=replace(REPORT, configuration_sha256="d" * 64)),
            R.REPORT_MISMATCH,
        ),
        (replace(BACKEND, report=replace(REPORT, backend_id="other")), R.REPORT_MISMATCH),
        (replace(BACKEND, report=replace(REPORT, passed=False)), R.REPORT_FAILED),
        (replace(BACKEND, report=replace(REPORT, signature_verified=False)), R.REPORT_UNSIGNED),
        (
            replace(BACKEND, report=replace(REPORT, environment=ConformanceEnvironment.CI)),
            R.REPORT_UNSIGNED,
        ),
        (replace(BACKEND, owner_approval=None), R.OWNER_APPROVAL_MISSING),
        (
            replace(BACKEND, owner_approval=replace(APPROVAL, approved=False)),
            R.OWNER_APPROVAL_MISSING,
        ),
        (
            replace(BACKEND, owner_approval=replace(APPROVAL, report_id="r-0")),
            R.OWNER_APPROVAL_MISSING,
        ),
        (
            replace(BACKEND, owner_approval=replace(APPROVAL, configuration_sha256="d" * 64)),
            R.OWNER_APPROVAL_MISSING,
        ),
        (
            replace(BACKEND, owner_approval=replace(APPROVAL, approver_id="admin1")),
            R.OWNER_CONFLICT,
        ),
        (
            replace(BACKEND, owner_approval=replace(APPROVAL, approver_id="admin2")),
            R.OWNER_CONFLICT,
        ),
        (replace(BACKEND, justification=None), R.JUSTIFICATION_MISSING),
        (replace(BACKEND, justification="x" * 2001), R.JUSTIFICATION_MISSING),
        (replace(BACKEND, outsourcing_assessment=False), R.OUTSOURCING_ASSESSMENT_MISSING),
        (replace(BACKEND, active_backend_id="databricks"), R.ALREADY_ACTIVE),
        (replace(BACKEND, active_backend_id="other-lake"), R.ANOTHER_BACKEND_ACTIVE),
        (replace(BACKEND, backend_id="builtin"), R.BUILTIN_BACKEND),
        (replace(BACKEND, classification_cap=Classification.CID), R.CAP_TOO_HIGH),
    ],
)
def test_an_activation_fails_closed(facts: BackendFacts, refusal: LayersRefusal) -> None:
    assert backend_activation_allowed(OTHER_ADMIN, facts).refusal is refusal


def test_the_requester_cannot_activate() -> None:
    assert backend_activation_allowed(ADMIN, BACKEND).refusal is R.OWN_REQUEST


def test_an_owner_approval_is_good_for_one_activation_only() -> None:
    """LY-040: an approval an earlier activation named, or one decided before the
    backend's last deactivation, never activates again; a new approval does. Without a
    decision time it fails closed."""
    decided = replace(APPROVAL, decided_at=NOW)
    assert backend_activation_allowed(OTHER_ADMIN, replace(BACKEND, owner_approval=decided))
    used = replace(BACKEND, owner_approval=replace(decided, used=True))
    assert backend_activation_allowed(OTHER_ADMIN, used).refusal is R.OWNER_APPROVAL_USED
    for stopped in (NOW, NOW + timedelta(seconds=1)):
        before = replace(BACKEND, owner_approval=decided, last_deactivated_at=stopped)
        assert backend_activation_allowed(OTHER_ADMIN, before).refusal is R.OWNER_APPROVAL_USED
    undated = replace(BACKEND, last_deactivated_at=NOW)
    assert backend_activation_allowed(OTHER_ADMIN, undated).refusal is R.OWNER_APPROVAL_USED
    after = replace(BACKEND, owner_approval=decided, last_deactivated_at=NOW - timedelta(seconds=1))
    assert backend_activation_allowed(OTHER_ADMIN, after)


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.PLATFORM_ADMIN])
def test_only_a_platform_admin_activates(role: Role) -> None:
    assert backend_activation_allowed(person(role), BACKEND).refusal is R.NO_RULE


def test_an_approver_of_the_owner_group_approves() -> None:
    assert backend_owner_approval_allowed(OWNER, BACKEND)


@pytest.mark.parametrize(
    ("subject", "facts", "refusal"),
    [
        (person(Role.APPROVER, user_id="lmeier"), BACKEND, R.OWNER_NOT_IN_TEAM),
        (replace(OWNER, user_id="admin1"), BACKEND, R.OWNER_CONFLICT),
        (OWNER, replace(BACKEND, report=None), R.REPORT_MISSING),
        (OWNER, replace(BACKEND, report=replace(REPORT, passed=False)), R.REPORT_FAILED),
        (OWNER, replace(BACKEND, backend_id="builtin"), R.BUILTIN_BACKEND),
        (OWNER, replace(BACKEND, justification=None), R.JUSTIFICATION_MISSING),
        (person(Role.PLATFORM_ADMIN, groups=frozenset({"ciso-office"})), BACKEND, R.NO_RULE),
    ],
)
def test_an_owner_approval_is_refused(
    subject: Actor, facts: BackendFacts, refusal: LayersRefusal
) -> None:
    assert backend_owner_approval_allowed(subject, facts).refusal is refusal


def test_any_platform_admin_deactivates_at_once() -> None:
    assert deactivate_allowed(ADMIN, "databricks", "databricks")
    assert deactivate_allowed(OTHER_ADMIN, "databricks", "databricks")
    assert deactivate_allowed(ADMIN, "builtin", None).refusal is R.BUILTIN_BACKEND
    assert deactivate_allowed(ADMIN, "databricks", None).refusal is R.NOT_ACTIVE
    assert deactivate_allowed(LEAD, "databricks", "databricks").refusal is R.NO_RULE


def test_every_layer_action_is_a_policy_action() -> None:
    assert {a for a in Action if a.value.startswith(("layers.", "bronze."))} | {
        Action.FLOW_REPROCESS_REQUEST,
        Action.FLOW_REPROCESS_APPROVE,
    } == LAYER_ACTIONS


def test_the_route_table_covers_every_layer_route() -> None:
    routes = {r.operation_id for r in ROUTES if r.tag == "layers"}
    assert set(LAYER_ROUTE_ACTIONS) == routes - {"getTicketLineage", "listFlowReprocessRuns"}
    mutating = {r.operation_id for r in ROUTES if r.tag == "layers" and r.method != "GET"}
    assert mutating <= set(AUDITED)
    assert "getSignalRaw" in AUDITED


@pytest.mark.parametrize("action", sorted(LAYER_ACTIONS - {Action.LAYERS_READ}))
def test_an_auditor_only_reads(action: Action) -> None:
    assert action not in RULES[Role.AUDITOR]


def test_who_holds_the_raw_view() -> None:
    holders = {r for r in Role if Action.BRONZE_RAW_READ in RULES[r]}
    assert holders == {Role.ANALYST_L2, Role.INCIDENT_RESPONDER}


def run(run_id: str, *, recorded: bool = False, days_back: int = 3) -> ShadowRunFacts:
    """A shadow run, recorded or not (LAYERS L8)."""
    started = NOW
    return ShadowRunFacts(
        run_id=run_id,
        candidate_version=2,
        prod_version=1,
        status=ShadowRunStatus.COMPLETED,
        batches=2,
        recorded=recorded,
        started_at=started if recorded else None,
        window_from=started - timedelta(days=days_back) if recorded else None,
        window_to=started - timedelta(days=days_back - 1) if recorded else None,
    )


def content(*runs: ShadowRunFacts) -> ContentTestFacts:
    return ContentTestFacts(version=2, shadow_runs=runs, prod_version=1)


def test_a_recorded_shadow_batch_counts_and_is_listed_as_recorded() -> None:
    check = shadow_check(content(run("live"), run("recorded", recorded=True)), None)
    assert check.passed
    assert check.shadow_batches == 4
    assert check.shadow_run_ids == ("live", "recorded")
    assert check.recorded_shadow_run_ids == ("recorded",)


def test_a_recorded_batch_older_than_7_days_does_not_count() -> None:
    old = run("old", recorded=True, days_back=8)
    assert not recorded_window_counts(old)
    check = shadow_check(content(run("live"), old), None)
    assert not check.passed
    assert check.shadow_batches == 2
    assert check.recorded_shadow_run_ids == ()


def test_a_recorded_run_without_its_window_does_not_count() -> None:
    blind = replace(run("blind", recorded=True), window_from=None)
    assert not recorded_window_counts(blind)
    future = replace(run("late", recorded=True), window_to=NOW + timedelta(hours=1))
    assert not recorded_window_counts(future)
    assert recorded_window_counts(run("seven", recorded=True, days_back=7))


def test_recorded_runs_need_review_like_live_ones() -> None:
    runs = content(run("a", recorded=True), run("b", recorded=True))
    check = shadow_check(runs, frozenset({"a"}))
    assert check.shadow_batches == 2
    assert check.recorded_shadow_run_ids == ("a",)
    assert not check.passed
