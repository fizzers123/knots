"""LIVE rules (LV-001): the promotion gate with scenario and shadow runs, the rollback of a
degraded version, the ``testing`` exclusions and system tags nobody can touch."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.content_tests import (
    AUDIT_FLOW_ROLLED_BACK,
    PromotionCheckName,
    PromotionGate,
    PromotionRefusal,
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.tags import MIGRATED_HISTORY_TAG, TESTING_TAG, TagKind
from vibesoar_policy import (
    Action,
    Actor,
    AutomationMode,
    ContentTestFacts,
    Context,
    FlowVersionFacts,
    Purpose,
    Reason,
    Resource,
    ResourceKind,
    RollbackFacts,
    ScenarioFacts,
    ScenarioRunFacts,
    ShadowRunFacts,
    TagFacts,
    automation_mode,
    can,
    counts_in,
    excluded_tags,
    in_analyst_queue,
    in_canary_namespace,
    in_metrics,
    matches_tag_filter,
    may_correlate,
    may_manage_tag,
    may_read_tags,
    may_run_real_action,
    notifies,
    promotion_allowed,
    reporting_applies,
    rollback_allowed,
    signal_is_testing,
    sla_applies,
    ticket_tag_change,
)
from vibesoar_policy.content_tests import AUDITED
from vibesoar_policy.engine import RULES
from vibesoar_policy.lint import LintFacts
from vibesoar_policy.testing import CanaryRegistration, canary_lookalike

C = PromotionCheckName
COMMIT = "a" * 40
OTHER_COMMIT = "d" * 40
NOTEBOOK = "b" * 64
TEST = "c" * 64
SCENARIO_SHA = "e" * 64
T0 = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)
S1 = "0b7e4d1a-5c2f-4e8a-b9d3-1f2e3d4c5b6a"
S2 = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"


def person(user_id: str, *roles: Role, groups: tuple[str, ...] = ()) -> Actor:
    return Actor(
        user_id=user_id,
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL,
    )


ADMIN1 = person("admin1", Role.PLATFORM_ADMIN)
ADMIN2 = person("admin2", Role.PLATFORM_ADMIN)
ADMIN3 = person("admin3", Role.PLATFORM_ADMIN)
PFREI = person("pfrei", Role.SOC_LEAD, Role.INCIDENT_RESPONDER, groups=("soc-leads", "soc-l2"))
RKELLER = person("rkeller", Role.ANALYST_L2, groups=("soc-l2",))
AVOGEL = person("avogel", Role.ANALYST_L1, groups=("soc-l1",))
AUDITOR = person("auditor1", Role.AUDITOR)
JMEIER = person("jmeier", Role.EMPLOYEE, groups=("finance",))
RHUBER = person("rhuber", Role.APPROVER, groups=("finance",))
EVERYONE = (ADMIN1, ADMIN2, PFREI, RKELLER, AVOGEL, AUDITOR, JMEIER, RHUBER)
ALL_ROLES = person("root", *Role, groups=("soc-l2", "soc-l1", "soc-leads"))


def run(
    scenario_id: str,
    status: ScenarioRunStatus = ScenarioRunStatus.PASSED,
    *,
    at: int = 0,
    commit: str = COMMIT,
    sha: str = SCENARIO_SHA,
    environment: ScenarioEnvironment = ScenarioEnvironment.TEST,
) -> ScenarioRunFacts:
    return ScenarioRunFacts(
        scenario_id=scenario_id,
        scenario_sha256=sha,
        commit_sha=commit,
        environment=environment,
        status=status,
        started_at=T0 + timedelta(minutes=at),
    )


def shadow(
    run_id: str, batches: int = 3, status: ShadowRunStatus = ShadowRunStatus.COMPLETED
) -> ShadowRunFacts:
    return ShadowRunFacts(
        run_id=run_id, candidate_version=2, prod_version=1, status=status, batches=batches
    )


SCENARIOS = (ScenarioFacts("credential-stealer", SCENARIO_SHA), ScenarioFacts("info", SCENARIO_SHA))
GOOD_TESTS = ContentTestFacts(
    version=2,
    scenarios=SCENARIOS,
    scenario_runs=(run("credential-stealer"), run("info")),
    shadow_runs=(shadow(S1),),
    prod_version=1,
)
VERSION = FlowVersionFacts(
    author_id="admin1",
    author_is_platform_admin=True,
    status=FlowVersionStatus.IN_TEST,
    commit_sha=COMMIT,
    notebook_sha256=NOTEBOOK,
    test_sha256=TEST,
    test_passed=True,
    tests_run=6,
    coverage_percent=100.0,
    contributor_ids=frozenset({"admin1"}),
    contributors_are_admins=True,
    deployed_by="admin3",
    clean_test_run=True,
    content_tests=GOOD_TESTS,
    lint=LintFacts(
        version_ref="defender-xdr-normalise:2", evaluated_at=datetime(2026, 11, 2, tzinfo=UTC)
    ),
)
CONFIRMED = Context(
    confirmed_commit_sha=COMMIT,
    confirmed_notebook_sha256=NOTEBOOK,
    confirmed_test_sha256=TEST,
    reviewed_shadow_run_ids=frozenset({S1}),
)


def version(facts: FlowVersionFacts = VERSION) -> Resource:
    return Resource(kind=ResourceKind.FLOW_VERSION, flow_version=facts)


def with_content(content: ContentTestFacts) -> Resource:
    return version(replace(VERSION, content_tests=content))


def refusals(resource: Resource, ctx: Context = CONFIRMED, who: Actor = ADMIN2) -> dict[C, Reason]:
    gate = promotion_allowed(who, resource, ctx)
    return {c.name: c.refusal for c in gate.checks if c.refusal is not None}


def test_a_fully_tested_version_is_promoted_by_a_second_admin() -> None:
    """The promotion gate (L8)."""
    gate = promotion_allowed(ADMIN2, version(), CONFIRMED)
    assert gate.allowed
    assert gate.decision.allowed
    assert [c.name for c in gate.checks] == list(PromotionCheckName)
    assert can(ADMIN2, Action.FLOW_PROMOTE, version(), CONFIRMED)


def test_promotion_is_refused_without_scenarios() -> None:
    assert refusals(version(replace(VERSION, content_tests=None))) == {
        C.SCENARIOS: Reason.SCENARIOS_MISSING,
        C.SHADOW: Reason.SHADOW_INSUFFICIENT,
    }
    assert refusals(with_content(replace(GOOD_TESTS, scenarios=()))) == {
        C.SCENARIOS: Reason.SCENARIOS_MISSING
    }
    gate = promotion_allowed(ADMIN2, with_content(replace(GOOD_TESTS, scenarios=())), CONFIRMED)
    assert gate.decision.reason is Reason.SCENARIOS_MISSING


@pytest.mark.parametrize(
    "runs",
    [
        (),
        (run("credential-stealer"),),
        (run("credential-stealer"), run("info", commit=OTHER_COMMIT)),
        (run("credential-stealer"), run("info", environment=ScenarioEnvironment.CI)),
        (run("credential-stealer"), run("info", sha="f" * 64)),
        (run("credential-stealer"), run("info", ScenarioRunStatus.RUNNING)),
    ],
    ids=["none", "one-missing", "other-commit", "ci-only", "old-content", "still-running"],
)
def test_every_scenario_needs_a_finished_test_run_for_the_commit(
    runs: tuple[ScenarioRunFacts, ...],
) -> None:
    gate = promotion_allowed(
        ADMIN2, with_content(replace(GOOD_TESTS, scenario_runs=runs)), CONFIRMED
    )
    assert not gate.allowed
    scenarios = gate.checks[2]
    assert scenarios.refusal is Reason.SCENARIOS_MISSING
    assert "info" in scenarios.scenario_ids_missing


def test_a_failing_scenario_refuses_and_is_named() -> None:
    """A later pass after a failure counts again."""
    runs = (
        run("credential-stealer"),
        run("credential-stealer", ScenarioRunStatus.FAILED, at=5),
        run("info", ScenarioRunStatus.ERROR),
        run("info", at=10),
    )
    gate = promotion_allowed(
        ADMIN2, with_content(replace(GOOD_TESTS, scenario_runs=runs)), CONFIRMED
    )
    scenarios = gate.checks[2]
    assert scenarios.refusal is Reason.SCENARIOS_FAILED
    assert scenarios.scenario_ids_failed == ("credential-stealer",)
    assert scenarios.scenario_ids_passed == ("info",)
    rerun = (*runs, run("credential-stealer", at=20))
    assert promotion_allowed(
        ADMIN2, with_content(replace(GOOD_TESTS, scenario_runs=rerun)), CONFIRMED
    ).allowed


@pytest.mark.parametrize(
    ("runs", "reason"),
    [
        ((), Reason.SHADOW_INSUFFICIENT),
        ((shadow(S1, 2),), Reason.SHADOW_INSUFFICIENT),
        ((shadow(S1, 3, ShadowRunStatus.FAILED),), Reason.SHADOW_INSUFFICIENT),
        ((shadow(S1, 3, ShadowRunStatus.RUNNING),), Reason.SHADOW_INSUFFICIENT),
        ((replace(shadow(S1), prod_version=7),), Reason.SHADOW_INSUFFICIENT),
        ((replace(shadow(S1), candidate_version=3),), Reason.SHADOW_INSUFFICIENT),
        ((shadow(S2),), Reason.SHADOW_NOT_REVIEWED),
    ],
    ids=["none", "too-few", "failed", "running", "old-prod", "other-candidate", "not-reviewed"],
)
def test_promotion_is_refused_without_enough_reviewed_shadow_batches(
    runs: tuple[ShadowRunFacts, ...], reason: Reason
) -> None:
    assert refusals(with_content(replace(GOOD_TESTS, shadow_runs=runs))) == {C.SHADOW: reason}


def test_shadow_batches_add_up_and_n_is_configurable() -> None:
    runs = (shadow(S1, 1), shadow(S2, 2))
    ctx = replace(CONFIRMED, reviewed_shadow_run_ids=frozenset({S1, S2}))
    gate = promotion_allowed(ADMIN2, with_content(replace(GOOD_TESTS, shadow_runs=runs)), ctx)
    assert gate.allowed
    assert gate.checks[3].shadow_batches == 3
    assert gate.checks[3].shadow_run_ids == (S1, S2)
    assert refusals(
        with_content(replace(GOOD_TESTS, shadow_runs=runs, required_shadow_batches=5)), ctx
    ) == {C.SHADOW: Reason.SHADOW_INSUFFICIENT}


def test_the_preview_counts_every_completed_shadow_run() -> None:
    preview = replace(CONFIRMED, reviewed_shadow_run_ids=None)
    assert promotion_allowed(
        ADMIN2, with_content(replace(GOOD_TESTS, shadow_runs=(shadow(S2),))), preview
    ).allowed


def test_the_first_promotion_of_a_flow_waives_the_shadow_check_only() -> None:
    gate = promotion_allowed(
        ADMIN2, with_content(replace(GOOD_TESTS, prod_version=None, shadow_runs=())), CONFIRMED
    )
    assert gate.allowed
    assert gate.checks[3].waived
    assert refusals(with_content(replace(GOOD_TESTS, prod_version=None, scenarios=()))) == {
        C.SCENARIOS: Reason.SCENARIOS_MISSING
    }


@pytest.mark.parametrize(
    ("who", "facts", "reason"),
    [
        (ADMIN1, VERSION, Reason.OWN_COMMIT),
        (
            ADMIN2,
            replace(VERSION, contributor_ids=frozenset({"admin1", "admin2"})),
            Reason.OWN_COMMIT,
        ),
        (ADMIN3, VERSION, Reason.OWN_DEPLOYMENT),
        (ADMIN2, replace(VERSION, contributors_are_admins=False), Reason.AUTHOR_NOT_ADMIN),
        (PFREI, VERSION, Reason.NO_RULE),
        (AUDITOR, VERSION, Reason.NO_RULE),
    ],
)
def test_four_eyes_is_unchanged(who: Actor, facts: FlowVersionFacts, reason: Reason) -> None:
    assert refusals(version(facts), who=who) == {C.FOUR_EYES: reason}


def test_unit_test_test_run_and_hashes_still_gate() -> None:
    assert refusals(version(replace(VERSION, coverage_percent=99.0))) == {
        C.UNIT_TEST: Reason.TEST_INSUFFICIENT
    }
    assert refusals(version(replace(VERSION, clean_test_run=False))) == {
        C.TEST_RUN: Reason.TEST_RUN_MISSING
    }
    assert refusals(version(replace(VERSION, status=FlowVersionStatus.TESTED))) == {
        C.TEST_RUN: Reason.NOT_IN_TEST
    }
    assert refusals(version(), replace(CONFIRMED, confirmed_test_sha256="0" * 64)) == {
        C.TEST_RUN: Reason.HASH_MISMATCH
    }


def test_the_gate_is_never_wider_than_the_wrong_resource() -> None:
    gate = promotion_allowed(ADMIN2, Resource(kind=ResourceKind.FLOW), CONFIRMED)
    assert not gate.allowed
    assert gate.decision.reason is Reason.WRONG_RESOURCE


def test_the_gate_maps_to_the_contract_with_its_evidence() -> None:
    runs = (run("credential-stealer", ScenarioRunStatus.FAILED),)
    gate = promotion_allowed(
        ADMIN1, with_content(replace(GOOD_TESTS, scenario_runs=runs, shadow_runs=())), CONFIRMED
    )
    contract = gate.to_contract(flow_id="defender-xdr", version=2, commit_sha=COMMIT, now=T0)
    assert isinstance(contract, PromotionGate)
    assert not contract.allowed
    by_name = {c.name: c for c in contract.checks}
    assert by_name[C.SCENARIOS].scenario_ids_failed == ["credential-stealer"]
    assert by_name[C.SCENARIOS].scenario_ids_missing == ["info"]
    assert by_name[C.SHADOW].refusal is PromotionRefusal.SHADOW_INSUFFICIENT
    assert by_name[C.FOUR_EYES].refusal is PromotionRefusal.OWN_COMMIT
    allowed = promotion_allowed(ADMIN2, version(), CONFIRMED)
    assert allowed.to_contract(flow_id="defender-xdr", version=2, commit_sha=COMMIT, now=T0)


def test_promotion_refusals_are_policy_reasons() -> None:
    assert {r.value for r in PromotionRefusal} <= {r.value for r in Reason}


DEGRADED = RollbackFacts(prod_version=2, prod_status=FlowVersionStatus.DEGRADED, rollback_version=1)
"""A degraded version to roll back (L10)."""


@pytest.mark.parametrize("admin", [ADMIN1, ADMIN2, ADMIN3], ids=lambda a: a.user_id)
def test_any_platform_admin_rolls_back_a_degraded_version(admin: Actor) -> None:
    """One click, no second person: admin1 wrote version 2 and may still roll it back."""
    assert rollback_allowed(admin, "defender-xdr", DEGRADED, from_version=2, to_version=1)


def test_a_rollback_is_audited() -> None:
    assert AUDITED[Action.FLOW_ROLLBACK] == AUDIT_FLOW_ROLLED_BACK == "flow.rolled_back"


@pytest.mark.parametrize("who", [PFREI, RKELLER, AUDITOR, JMEIER, RHUBER], ids=lambda a: a.user_id)
def test_nobody_else_rolls_back(who: Actor) -> None:
    decision = rollback_allowed(who, "defender-xdr", DEGRADED, from_version=2, to_version=1)
    assert decision.reason is Reason.NO_RULE


@pytest.mark.parametrize(
    ("facts", "versions", "reason"),
    [
        (replace(DEGRADED, prod_status=FlowVersionStatus.IN_PROD), (2, 1), Reason.NOT_DEGRADED),
        (replace(DEGRADED, prod_status=None, prod_version=None), (2, 1), Reason.NOT_DEGRADED),
        (replace(DEGRADED, rollback_version=None), (2, 1), Reason.NO_PREVIOUS_VERSION),
        (DEGRADED, (2, 3), Reason.VERSION_MISMATCH),
        (DEGRADED, (3, 1), Reason.VERSION_MISMATCH),
    ],
)
def test_a_rollback_only_leaves_a_degraded_version_as_confirmed(
    facts: RollbackFacts, versions: tuple[int, int], reason: Reason
) -> None:
    decision = rollback_allowed(
        ADMIN2, "defender-xdr", facts, from_version=versions[0], to_version=versions[1]
    )
    assert decision.reason is reason


def test_rollback_without_facts_is_the_wrong_resource() -> None:
    assert (
        can(ADMIN2, Action.FLOW_ROLLBACK, Resource(kind=ResourceKind.FLOW)).reason
        is Reason.WRONG_RESOURCE
    )


REAL = ("third-party",)
"""The tags of a real item, for the testing exclusions (L9)."""
TESTING = (TESTING_TAG, "third-party")


@pytest.mark.parametrize("purpose", list(Purpose))
def test_a_testing_item_counts_nowhere(purpose: Purpose) -> None:
    assert not counts_in(TESTING, purpose)
    assert counts_in(REAL, purpose)
    assert counts_in((), purpose)


def test_the_named_exclusions_hold() -> None:
    for predicate in (sla_applies, reporting_applies, notifies, in_metrics):
        assert not predicate(TESTING), predicate.__name__
        assert predicate(REAL), predicate.__name__
        assert predicate([MIGRATED_HISTORY_TAG]), predicate.__name__


def test_no_testing_or_canary_item_in_an_analyst_queue() -> None:
    assert not in_analyst_queue(TESTING, "soc-l1")
    assert not in_analyst_queue(REAL, "knots-canary")
    assert in_analyst_queue(REAL, "soc-l1")


def test_an_automation_on_a_testing_item_only_dry_runs() -> None:
    assert automation_mode(ticket_tags=TESTING) is AutomationMode.DRY_RUN
    assert automation_mode(signal_testing=True) is AutomationMode.DRY_RUN
    assert automation_mode(ticket_tags=REAL, signal_testing=True) is AutomationMode.DRY_RUN
    assert automation_mode(ticket_tags=REAL) is AutomationMode.LIVE
    assert not may_run_real_action(ticket_tags=TESTING)
    assert not may_run_real_action(signal_testing=True)
    assert may_run_real_action(ticket_tags=REAL)


def test_lists_leave_out_testing_unless_asked() -> None:
    assert excluded_tags((), include_testing=False) == {TESTING_TAG}
    assert excluded_tags(["third-party"], include_testing=True) == {"third-party"}
    hidden = excluded_tags((), include_testing=False)
    assert not matches_tag_filter(TESTING, none_of=hidden)
    assert matches_tag_filter(REAL, none_of=hidden)
    assert matches_tag_filter(TESTING, any_of=[TESTING_TAG])
    assert not matches_tag_filter(REAL, any_of=["lessons-learned"])
    assert matches_tag_filter(REAL, any_of=["lessons-learned", "third-party"])


@pytest.mark.parametrize(
    ("entity", "inside"),
    [
        ("ip:198.51.100.250", True),
        ("ip:198.51.100.254", True),
        ("ip:198.51.100.249", False),
        ("ip:198.51.100.255", False),
        ("ip:203.0.113.47", False),
        ("ip:2001:db8::1", False),
        ("ip:not-an-ip", False),
        ("domain:canary-xdr.example", True),
        ("domain:canary-xdr.example.com", False),
        ("domain:evil.canary-xdr.example", False),
        ("domain:bank.example", False),
        ("device:canary-ws-01", True),
        ("user:canary-bot", True),
        ("device:laptop-zh-0412", False),
        ("device:canary-", True),
        ("canary-ws-01", False),
        ("device:", False),
    ],
)
def test_the_canary_format(entity: str, inside: bool) -> None:
    """The format alone (a look-alike) is never the namespace: only declared entities are."""
    assert canary_lookalike(entity) is inside
    assert in_canary_namespace(entity, {entity}) is inside
    assert not in_canary_namespace(entity, set())


def test_a_signal_is_testing_only_when_registered_and_every_entity_is_declared() -> None:
    """A real alert that mentions a canary address stays real: nothing can be hidden. The
    namespace without a registration is never enough."""
    declared = frozenset({"device:canary-ws-01", "ip:198.51.100.250"})
    registered = CanaryRegistration("run-1", frozenset({S1}), declared)
    assert signal_is_testing(S1, ["device:canary-ws-01", "ip:198.51.100.250"], registered)
    assert not signal_is_testing(S1, ["device:laptop-zh-0412", "ip:198.51.100.250"], registered)
    assert not signal_is_testing(S1, [], registered)
    assert not signal_is_testing(S1, ["device:canary-ws-01", "ip:198.51.100.250"], None)
    assert not signal_is_testing(S2, ["device:canary-ws-01"], registered)


def test_test_data_and_real_cases_never_mix() -> None:
    assert may_correlate(signal_testing=True, ticket_tags=TESTING)
    assert may_correlate(signal_testing=False, ticket_tags=REAL)
    assert not may_correlate(signal_testing=True, ticket_tags=REAL)
    assert not may_correlate(signal_testing=False, ticket_tags=TESTING)


THIRD_PARTY = TagFacts("third-party", TagKind.TEAM)
"""A team tag (L12)."""
SYSTEM = (TagFacts(TESTING_TAG, TagKind.SYSTEM), TagFacts(MIGRATED_HISTORY_TAG, TagKind.SYSTEM))


def ticket(group: str = "soc-l2") -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48213",
        ticket_id="SEC-INC-48213",
        ticket_type=TicketType.INCIDENT,
        state="contained",
        classification=Classification.INTERNAL,
        assignment_group_id=group,
        assignee_id="rkeller",
    )


@pytest.mark.parametrize("tag", SYSTEM, ids=lambda t: t.id)
@pytest.mark.parametrize("adding", [True, False], ids=["add", "remove"])
@pytest.mark.parametrize("who", [*EVERYONE, ALL_ROLES], ids=lambda a: a.user_id)
def test_nobody_sets_or_removes_a_system_tag(who: Actor, tag: TagFacts, adding: bool) -> None:
    assert ticket_tag_change(who, ticket(), tag, adding=adding).reason is Reason.SYSTEM_TAG


def test_a_reserved_id_is_a_system_tag_whatever_its_kind_says() -> None:
    forged = TagFacts(TESTING_TAG, TagKind.TEAM)
    assert ticket_tag_change(RKELLER, ticket(), forged, adding=True).reason is Reason.SYSTEM_TAG
    assert may_manage_tag(PFREI, forged).reason is Reason.SYSTEM_TAG


def test_team_tags_by_whoever_may_update_the_work_item() -> None:
    assert ticket_tag_change(RKELLER, ticket(), THIRD_PARTY, adding=True)
    assert ticket_tag_change(RKELLER, ticket(), THIRD_PARTY, adding=False)
    assert ticket_tag_change(PFREI, ticket(), THIRD_PARTY, adding=True)
    for who in (AVOGEL, AUDITOR, ADMIN1, JMEIER, RHUBER):
        decision = ticket_tag_change(who, ticket(), THIRD_PARTY, adding=True)
        assert not decision, who.user_id
        assert decision == can(who, Action.TICKET_UPDATE, ticket())


def test_an_inactive_tag_is_removed_but_never_added() -> None:
    old = TagFacts("old-campaign", TagKind.TEAM, active=False)
    assert ticket_tag_change(RKELLER, ticket(), old, adding=True).reason is Reason.TAG_INACTIVE
    assert ticket_tag_change(RKELLER, ticket(), old, adding=False)
    assert ticket_tag_change(RKELLER, ticket(), None, adding=True).reason is Reason.TAG_UNKNOWN


def test_the_catalog_is_managed_by_soc_leads_only() -> None:
    assert may_manage_tag(PFREI, THIRD_PARTY)
    for tag in SYSTEM:
        assert may_manage_tag(PFREI, tag).reason is Reason.SYSTEM_TAG
        assert may_manage_tag(ALL_ROLES, tag).reason is Reason.SYSTEM_TAG
    for who in (RKELLER, AVOGEL, AUDITOR, ADMIN1, JMEIER, RHUBER):
        assert may_manage_tag(who, THIRD_PARTY).reason is Reason.NO_RULE, who.user_id


def test_staff_read_the_catalog_employees_and_admins_do_not() -> None:
    for who in (PFREI, RKELLER, AVOGEL, AUDITOR, RHUBER):
        assert may_read_tags(who), who.user_id
    for who in (JMEIER, ADMIN1):
        assert not may_read_tags(who), who.user_id


def test_only_soc_leads_hold_tag_manage() -> None:
    assert {r for r, rules in RULES.items() if Action.TAG_MANAGE in rules} == {Role.SOC_LEAD}
    assert {r for r, rules in RULES.items() if Action.FLOW_ROLLBACK in rules} == {
        Role.PLATFORM_ADMIN
    }
