"""FT-030: the SOC's suppressions as pure functions (ADR 0025 S2, S3, S5).

One refusing test per guardrail, each with its reason code; a suppression never hides a
``high`` or ``critical`` signal; expiry ends a suppression on a frozen clock; four-eyes
with the user's Q2 (the peer step is an L2 analyst or a SOC lead).
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.enums import Capability, Classification, Role, TicketType
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionApprovalStep,
    SuppressionDetectionKey,
    SuppressionOutcome,
    SuppressionRefusalReason,
    SuppressionScope,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.config.detection.compiler import compile_baseline
from vibesoar_policy.suppressions import (
    ActiveSuppression,
    Approver,
    CreatingTicket,
    HostService,
    MatchSignal,
    Requester,
    RequestFacts,
    approval_steps,
    check_renewal,
    check_request,
    match,
    may_decide,
    missing_step,
    standing_match,
)

R = SuppressionRefusalReason
NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
PRINTER_IP = "ip:198.51.100.110"
PRINTER = "device:prt-zh-01"
SCOPE = SuppressionScope(
    source_id="fortianalyzer",
    kinds=[SignalKind.ALERT],
    severities=[SignalSeverity.MEDIUM],
    detection=SuppressionDetectionKey(category="network-anomaly", title_prefix="tcp_port_scan"),
    entities=[PRINTER_IP, PRINTER],
)
SWEEP = MatchSignal(
    source_id="fortianalyzer",
    kind=SignalKind.ALERT,
    severity=SignalSeverity.MEDIUM,
    title="tcp_port_scan from 198.51.100.110",
    classification=Classification.CONFIDENTIAL,
    entity_ids=(PRINTER_IP,),
    category="network-anomaly",
)
TICKET = CreatingTicket(
    id="SEC-PRB-48990",
    type=TicketType.PROBLEM,
    capability=Capability.DETECTION,
    classification=Classification.CONFIDENTIAL,
    may_update=True,
)
L1 = Requester("avogel", frozenset({Role.ANALYST_L1}))


def guardrails() -> SuppressionGuardrails:
    return compile_baseline().guardrails


def active(
    scope: SuppressionScope = SCOPE,
    outcome: SuppressionOutcome = SuppressionOutcome.SUPPRESS,
    *,
    days: int = 7,
    state: SuppressionState = SuppressionState.ACTIVE,
    sid: str = "SUP-1",
) -> ActiveSuppression:
    return ActiveSuppression(
        id=sid,
        revision=1,
        state=state,
        scope=scope,
        outcome=outcome,
        starts_at=NOW,
        expires_at=NOW + timedelta(days=days),
    )


FACTS = RequestFacts(
    requester=L1,
    ticket=TICKET,
    scope=SCOPE,
    outcome=SuppressionOutcome.SUPPRESS,
    expires_at=NOW + timedelta(days=7),
)


def scope(**changes: object) -> SuppressionScope:
    """``SCOPE`` with ``changes``, validated again as the contract would."""
    data = SCOPE.model_dump(by_alias=False)
    data.update(changes)
    return SuppressionScope.model_validate(data)


def refused(facts: RequestFacts = FACTS) -> tuple[SuppressionRefusalReason, ...]:
    return check_request(facts, guardrails(), NOW)


def test_the_printer_sweep_is_suppressed() -> None:
    found = match(SWEEP, [active()], guardrails(), NOW)
    assert found is not None
    assert (found.suppression_id, found.outcome, found.canary) == (
        "SUP-1",
        SuppressionOutcome.SUPPRESS,
        False,
    )


@pytest.mark.parametrize("severity", [SignalSeverity.HIGH, SignalSeverity.CRITICAL])
def test_a_suppression_never_hides_a_high_or_critical_signal(severity: SignalSeverity) -> None:
    """SG1, checked on the signal's own severity at match time: even a scope that names
    the severity (which the contract allows and the guardrails refuse) matches nothing."""
    wide = scope(severities=[SignalSeverity.MEDIUM, SignalSeverity.HIGH, SignalSeverity.CRITICAL])
    signal = replace(SWEEP, severity=severity)
    assert match(signal, [active(wide)], guardrails(), NOW) is None
    assert match(signal, [active(wide, SuppressionOutcome.DOWNGRADE)], guardrails(), NOW) is None


def test_expiry_ends_a_suppression_on_a_frozen_clock() -> None:
    suppression = active(days=7)
    expires = NOW + timedelta(days=7)
    assert match(SWEEP, [suppression], guardrails(), expires - timedelta(microseconds=1))
    assert match(SWEEP, [suppression], guardrails(), expires) is None
    assert match(SWEEP, [suppression], guardrails(), expires + timedelta(days=1)) is None
    assert match(SWEEP, [suppression], guardrails(), NOW - timedelta(seconds=1)) is None


@pytest.mark.parametrize(
    "state",
    [s for s in SuppressionState if s is not SuppressionState.ACTIVE],
)
def test_only_an_active_suppression_matches(state: SuppressionState) -> None:
    """Q2: a requested suppression hides nothing; Q3: a suspended one stops hiding."""
    assert match(SWEEP, [active(state=state)], guardrails(), NOW) is None


def test_without_loaded_guardrails_nothing_matches() -> None:
    assert match(SWEEP, [active()], None, NOW) is None


def test_a_canary_is_matched_but_marked_never_suppressed() -> None:
    canary = replace(SWEEP, testing=True)
    found = match(canary, [active()], guardrails(), NOW)
    assert found is not None
    assert found.canary


@pytest.mark.parametrize(
    "signal",
    [
        replace(SWEEP, kind=SignalKind.REPORTED_MAIL),
        replace(SWEEP, kind=SignalKind.PORTAL_REPORT),
        replace(SWEEP, source_id="dlp-gateway"),
        replace(SWEEP, classification=Classification.CID),
    ],
    ids=["reported-mail", "portal-report", "dlp", "cid"],
)
def test_the_floors_are_checked_again_per_signal(signal: MatchSignal) -> None:
    """A scope that names what the guardrails refuse still matches nothing of it."""
    wide = scope(source_id=signal.source_id, kinds=list(SignalKind))
    assert match(signal, [active(wide)], guardrails(), NOW) is None
    assert match(
        replace(
            signal,
            kind=SignalKind.ALERT,
            source_id="fortianalyzer",
            classification=Classification.CONFIDENTIAL,
        ),
        [active()],
        guardrails(),
        NOW,
    )


def test_a_host_of_a_tier0_service_is_never_matched() -> None:
    """SG7 at match time: the inventory may have moved the host into a tier-0 service."""
    dc = replace(SWEEP, entity_ids=(PRINTER,))
    hosts = {PRINTER: HostService("AA-1250", ServiceCriticality.TIER0)}
    assert match(dc, [active()], guardrails(), NOW, hosts) is None
    assert match(dc, [active()], guardrails(), NOW) is not None


def test_a_service_scope_matches_the_hosts_of_that_service() -> None:
    service = active(scope(entities=[], service_id="AA-1580"))
    printer = replace(SWEEP, entity_ids=(PRINTER,))
    hosts = {PRINTER: HostService("AA-1580", ServiceCriticality.TIER3)}
    assert match(printer, [service], guardrails(), NOW, hosts) is not None
    assert match(printer, [service], guardrails(), NOW) is None


def test_another_host_title_or_category_does_not_match() -> None:
    for signal in (
        replace(SWEEP, entity_ids=("ip:198.51.100.120",)),
        replace(SWEEP, title="udp_flood from 198.51.100.110"),
        replace(SWEEP, category="malware"),
        replace(SWEEP, source_id="sentinel"),
    ):
        assert match(signal, [active()], guardrails(), NOW) is None, signal


def test_a_severity_the_guardrails_no_longer_allow_does_not_match() -> None:
    """A narrowed version applies at once, per signal (S1)."""
    narrowed = guardrails().model_copy(
        update={"outcomes": {SuppressionOutcome.SUPPRESS: (SignalSeverity.LOW,)}}
    )
    assert match(SWEEP, [active()], narrowed, NOW) is None


def test_the_first_suppression_by_number_wins() -> None:
    found = match(SWEEP, [active(sid="SUP-12"), active(sid="SUP-3")], guardrails(), NOW)
    assert found is not None
    assert found.suppression_id == "SUP-3"


def test_the_standing_rules_match_as_kn013s_did() -> None:
    eicar = MatchSignal(
        source_id="fortianalyzer",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.LOW,
        title="EICAR_TEST_FILE detected",
        classification=Classification.CONFIDENTIAL,
        entity_ids=(),
    )
    rule = standing_match(compile_baseline().standing, eicar)
    assert rule is not None
    assert (rule.id, rule.outcome) == ("eicar-test-file", "false_positive")
    high = replace(eicar, severity=SignalSeverity.HIGH)
    assert standing_match(compile_baseline().standing, high) is None


def test_the_printer_request_of_l1_fits() -> None:
    assert refused() == ()


def test_sg1_a_high_severity_is_refused() -> None:
    assert R.SEVERITY_NOT_SUPPRESSIBLE in refused(
        replace(FACTS, scope=scope(severities=[SignalSeverity.HIGH]))
    )


def test_sg2_a_reported_mail_and_a_portal_report_are_refused() -> None:
    for kind in (SignalKind.REPORTED_MAIL, SignalKind.PORTAL_REPORT):
        assert R.KIND_NOT_SUPPRESSIBLE in refused(replace(FACTS, scope=scope(kinds=[kind])))


@pytest.mark.parametrize("source", ["report-phishing", "portal", "dlp-gateway"])
def test_sg2_the_sensitive_sources_are_refused(source: str) -> None:
    assert R.SOURCE_NOT_SUPPRESSIBLE in refused(replace(FACTS, scope=scope(source_id=source)))


def test_sg5_an_expiry_is_required() -> None:
    assert R.EXPIRY_MISSING in refused(replace(FACTS, expires_at=None))
    assert R.EXPIRY_MISSING in refused(replace(FACTS, expires_at=NOW))


def test_sg5_never_longer_than_90_days() -> None:
    lead = Requester("kzimmermann", frozenset({Role.SOC_LEAD}))
    assert R.EXPIRY_TOO_LONG in refused(
        replace(FACTS, requester=lead, expires_at=NOW + timedelta(days=91))
    )


def test_sg6_a_cid_ticket_is_refused() -> None:
    cid = replace(TICKET, classification=Classification.CID)
    assert R.CLASSIFICATION_NOT_SUPPRESSIBLE in refused(replace(FACTS, ticket=cid))


def test_sg7_a_tier0_entity_or_service_is_refused() -> None:
    assert R.TIER0_SCOPE in refused(replace(FACTS, tier0_entities=frozenset({PRINTER})))
    l2 = Requester("rkeller", frozenset({Role.ANALYST_L2}))
    service = scope(entities=[], service_id="AA-1250")
    assert R.TIER0_SCOPE in refused(
        replace(FACTS, requester=l2, scope=service, service_tier=ServiceCriticality.TIER0)
    )


def test_sg8_nobody_hides_alerts_about_themselves() -> None:
    assert R.SELF_SCOPE in refused(replace(FACTS, scope=scope(entities=["user:avogel"])))


@pytest.mark.parametrize(
    "change",
    [
        {"detection": SuppressionDetectionKey()},
        {"detection": SuppressionDetectionKey(title_prefix="tcp")},
        {"detection": SuppressionDetectionKey(title_prefix="tcp     x")},
        {"service_id": "AA-1580"},
        {"entities": ["printer:prt-zh-01"]},
    ],
    ids=[
        "no-detection-key",
        "short-prefix",
        "short-prefix-after-whitespace",
        "entities-and-service",
        "unknown-kind",
    ],
)
def test_sg11_the_closed_scope_language(change: dict[str, object]) -> None:
    """FT-090: the prefix ``"tcp     x"`` is matched as ``"tcp x"``."""
    assert R.SCOPE_INVALID in refused(replace(FACTS, scope=scope(**change)))


@pytest.mark.parametrize(
    "ticket",
    [
        replace(TICKET, type=TicketType.FIREWALL_REQUEST),
        replace(TICKET, capability=Capability.FIREWALL_POLICY),
        replace(TICKET, may_update=False),
        replace(TICKET, closed=True),
    ],
    ids=["wrong-type", "wrong-team", "may-not-update", "closed"],
)
def test_sg12_the_creating_ticket(ticket: CreatingTicket) -> None:
    assert R.CREATING_TICKET_INVALID in refused(replace(FACTS, ticket=ticket))


def test_content_a_severity_outside_the_guardrails_is_refused() -> None:
    narrowed = guardrails().model_copy(update={"severities": (SignalSeverity.LOW,)})
    assert R.SEVERITY_NOT_ALLOWED in check_request(FACTS, narrowed, NOW)


def test_content_downgrade_of_a_low_signal_is_refused() -> None:
    low = scope(severities=[SignalSeverity.LOW])
    assert R.OUTCOME_NOT_ALLOWED in refused(
        replace(FACTS, scope=low, outcome=SuppressionOutcome.DOWNGRADE)
    )


def test_content_l1_may_not_ask_for_thirty_days() -> None:
    """ADR 0025 S9, step 4."""
    assert refused(replace(FACTS, expires_at=NOW + timedelta(days=30))) == (
        R.SCOPE_TOO_WIDE_FOR_ROLE,
    )


def test_content_l1_may_not_ask_for_a_service() -> None:
    service = scope(entities=[], service_id="AA-1580")
    assert R.SCOPE_TOO_WIDE_FOR_ROLE in refused(replace(FACTS, scope=service))


def test_content_too_many_entities_for_l1() -> None:
    many = scope(entities=[f"ip:198.51.100.{n}" for n in range(1, 7)])
    assert R.TOO_MANY_ENTITIES in refused(replace(FACTS, scope=many))


@pytest.mark.parametrize("role", [Role.AUDITOR, Role.PLATFORM_ADMIN, Role.EMPLOYEE, Role.APPROVER])
def test_content_a_role_without_a_width_cannot_create(role: Role) -> None:
    someone = Requester("someone", frozenset({role}))
    assert R.ROLE_CANNOT_CREATE in refused(replace(FACTS, requester=someone))


def test_content_an_auditor_who_is_also_an_analyst_still_cannot_create() -> None:
    both = Requester("someone", frozenset({Role.AUDITOR, Role.ANALYST_L2}))
    assert R.ROLE_CANNOT_CREATE in refused(replace(FACTS, requester=both))


def test_content_too_many_active() -> None:
    assert R.TOO_MANY_ACTIVE in refused(replace(FACTS, active_total=200))
    assert R.TOO_MANY_ACTIVE_FOR_SOURCE in refused(replace(FACTS, active_for_source=25))


def test_content_no_guardrails_no_suppression() -> None:
    assert check_request(FACTS, None, NOW) == (R.GUARDRAILS_UNAVAILABLE,)


def test_an_incident_responder_may_create_within_its_width() -> None:
    """Q2: the responder creates; it never approves (below)."""
    responder = Requester("pfrei", frozenset({Role.INCIDENT_RESPONDER}))
    assert refused(replace(FACTS, requester=responder, expires_at=NOW + timedelta(days=30))) == ()


L2 = Approver("rkeller", frozenset({Role.ANALYST_L2}))
LEAD = Approver("kzimmermann", frozenset({Role.SOC_LEAD}))
PEER = SuppressionApprovalStep.PEER
SOC_LEAD = SuppressionApprovalStep.SOC_LEAD


def test_the_printer_needs_one_peer() -> None:
    assert approval_steps(SCOPE, timedelta(days=7), guardrails()) == (PEER,)
    assert may_decide(PEER, L2, "avogel", SCOPE, guardrails()) is None


@pytest.mark.parametrize(
    ("the_scope", "days", "tier"),
    [
        (SCOPE, timedelta(days=8), None),
        (SCOPE.model_copy(update={"entities": [], "service_id": "AA-1580"}), timedelta(1), None),
        (SCOPE, timedelta(days=1), ServiceCriticality.TIER1),
    ],
    ids=["above-7-days", "service-width", "tier1"],
)
def test_the_guardrails_add_the_soc_lead_step(
    the_scope: SuppressionScope, days: timedelta, tier: ServiceCriticality | None
) -> None:
    assert approval_steps(the_scope, days, guardrails(), service_tier=tier) == (PEER, SOC_LEAD)


def test_sg10_the_widest_scope_and_a_person_need_the_soc_lead() -> None:
    widest = scope(entities=[])
    assert widest.width is SuppressionWidth.SOURCE_RULE
    assert SOC_LEAD in approval_steps(widest, timedelta(days=1), guardrails())
    person = scope(entities=["user:jmeier"])
    assert SOC_LEAD in approval_steps(person, timedelta(days=1), guardrails())
    assert missing_step((PEER, SOC_LEAD), {PEER}) is R.SOC_LEAD_REQUIRED
    assert missing_step((PEER, SOC_LEAD), {PEER, SOC_LEAD}) is None
    assert missing_step((PEER,), set()) is R.APPROVER_LACKS_ROLE


def test_a_preview_above_500_a_day_needs_the_soc_lead() -> None:
    assert SOC_LEAD in approval_steps(SCOPE, timedelta(days=1), guardrails(), preview_per_day=501)


def test_sg9_the_creator_never_approves() -> None:
    self_approval = Approver("avogel", frozenset({Role.ANALYST_L2, Role.SOC_LEAD}))
    assert may_decide(PEER, self_approval, "avogel", SCOPE, guardrails()) is R.APPROVER_IS_CREATOR


def test_sg9_one_person_fills_at_most_one_step() -> None:
    both = Approver("pfrei", frozenset({Role.ANALYST_L2, Role.SOC_LEAD}), {"pfrei": PEER})
    assert may_decide(SOC_LEAD, both, "avogel", SCOPE, guardrails()) is (
        R.APPROVER_ALREADY_APPROVED
    )


@pytest.mark.parametrize(
    "roles",
    [{Role.ANALYST_L1}, {Role.INCIDENT_RESPONDER}, {Role.APPROVER}, {Role.AUDITOR}],
    ids=["l1", "incident-responder", "approver", "auditor"],
)
def test_sg9_the_peer_step_is_an_l2_or_a_soc_lead_only(roles: set[Role]) -> None:
    """Q2: "a SOC L2 analyst and a SOC lead is enough"."""
    approver = Approver("someone", frozenset(roles))
    assert may_decide(PEER, approver, "avogel", SCOPE, guardrails()) is R.APPROVER_LACKS_ROLE


def test_sg9_the_soc_lead_step_needs_a_soc_lead() -> None:
    assert may_decide(SOC_LEAD, L2, "avogel", SCOPE, guardrails()) is R.APPROVER_LACKS_ROLE
    assert may_decide(SOC_LEAD, LEAD, "avogel", SCOPE, guardrails()) is None


def test_sg9_a_platform_admin_never_approves() -> None:
    admin = Approver("admin1", frozenset({Role.PLATFORM_ADMIN, Role.SOC_LEAD}))
    assert may_decide(SOC_LEAD, admin, "avogel", SCOPE, guardrails()) is R.APPROVER_LACKS_ROLE


def test_sg8_nobody_approves_hiding_their_own_alerts() -> None:
    about_rkeller = scope(entities=["user:rkeller"])
    assert may_decide(PEER, L2, "avogel", about_rkeller, guardrails()) is R.SELF_SCOPE


def test_a_renewal_within_the_window_fits() -> None:
    expires = NOW + timedelta(days=6)
    assert check_renewal(SuppressionState.ACTIVE, expires, 0, guardrails(), NOW) is None


def test_a_renewal_before_the_window_is_too_early() -> None:
    expires = NOW + timedelta(days=8)
    assert check_renewal(SuppressionState.ACTIVE, expires, 0, guardrails(), NOW) is (
        R.RENEWAL_TOO_EARLY
    )


def test_after_two_renewals_the_noise_is_tuned_at_the_product() -> None:
    expires = NOW + timedelta(days=1)
    assert check_renewal(SuppressionState.ACTIVE, expires, 2, guardrails(), NOW) is (
        R.RENEWALS_EXHAUSTED
    )
    assert check_renewal(SuppressionState.SUSPENDED, expires, 1, guardrails(), NOW) is None
