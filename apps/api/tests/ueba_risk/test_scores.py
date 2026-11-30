"""The risk page shows what the UEBA worker computed (no change of score), and masks the
restricted factors exactly as ``vibesoar_policy.need_to_know`` decides (no database).

Every case is built by the worker itself (``worker_scores``): the shipped flow's scenario
contexts, scored by the KNOTS default and stored as ``store_score`` stores them.
"""

import json
from datetime import UTC

import pytest
from pydantic import JsonValue

from vibesoar_api.insider_cases.service import names_ueba_title
from vibesoar_api.ueba_risk import stored as stored_module
from vibesoar_api.ueba_risk.case import case_description, case_title
from vibesoar_api.ueba_risk.scores import FinishedDecision, history_point, risk_score
from vibesoar_api.ueba_risk.stored import StoredScore, stored_restricted, stored_score
from vibesoar_contracts.decisions import DecisionStatus
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ueba import (
    RiskEvidenceKind,
    RiskFactorStatus,
    RiskScore,
    RiskScoredByKind,
    UserRisk,
)
from vibesoar_policy import HR_GRANT, Actor
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import baseline_documents, compile_rbac
from vibesoar_policy.need_to_know import redact
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.models import band_for

from .worker_scores import DEPARTING, NAMES, attributes, days_ago, record, scored

HR_TEXTS = ("notice period", "role change", "noticePeriod", "roleChange", "78")
"""What must never reach a reader without the topic (the departing RM's HR values)."""


def _actor(
    *roles: Role,
    grants: frozenset[str] = frozenset(),
    groups: frozenset[str] = frozenset(),
    clearance: Classification = Classification.CONFIDENTIAL,
) -> Actor:
    return Actor(
        user_id="caller",
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=clearance,
        grants=grants,
    )


HOLDERS = [
    pytest.param(_actor(role, grants=frozenset({HR_GRANT})), id=f"{role.value} with the grant")
    for role in (Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.APPROVER)
]
NOT_HOLDERS = [
    pytest.param(_actor(Role.ANALYST_L1), id="SOC L1 without the topic"),
    pytest.param(_actor(Role.ANALYST_L2), id="SOC L2 without the topic"),
    pytest.param(_actor(Role.INCIDENT_RESPONDER), id="responder without the topic"),
    pytest.param(_actor(Role.AUDITOR, grants=frozenset({HR_GRANT})), id="auditor with the grant"),
    pytest.param(
        _actor(Role.PLATFORM_ADMIN, grants=frozenset({HR_GRANT})), id="admin with the grant"
    ),
    pytest.param(
        _actor(Role.ANALYST_L2, grants=frozenset({HR_GRANT}), clearance=Classification.INTERNAL),
        id="grant without clearance",
    ),
    pytest.param(
        _actor(Role.ANALYST_L2, grants=frozenset({"need-to-know:finance"})), id="other topic"
    ),
    pytest.param(
        _actor(Role.ANALYST_L2, groups=frozenset({"insider-risk"})),
        id="Insider Risk under the baseline (no team holds hr)",
    ),
]


def _page(actor: Actor, name: str = DEPARTING, *, history: int = 0) -> RiskScore:
    """The page's score for ``actor``, the way ``service.user_risk`` builds it: the
    attributes through ``redact`` first, then ``risk_score``."""
    shown = redact(attributes(name), actor).attributes
    stored = stored_score(shown["ueba"])
    assert stored is not None
    envelope = shown["uebaHr"]
    topic = envelope.get("needToKnow") if isinstance(envelope, dict) else None
    return risk_score(
        stored,
        stored_restricted(envelope),
        has_envelope=True,
        envelope_topic=topic if isinstance(topic, str) else None,
        decisions=[_decision(name, days) for days in range(history, 0, -1)],
    )


def _decision(name: str, days: int) -> FinishedDecision:
    return FinishedDecision(
        decided_at=days_ago(days),
        status=DecisionStatus.FALLBACK,
        flow_id=None,
        flow_version=None,
        fallback_reason="no_flow",
        record=record(name),
    )


def _text(score: RiskScore) -> str:
    return json.dumps(score.model_dump(mode="json", by_alias=True))


def test_the_constants_are_the_workers() -> None:
    assert {f.value for f in weights.RESTRICTED_FACTORS} == stored_module.RESTRICTED_FACTORS
    assert stored_module.MEDIUM_FROM == weights.MEDIUM_FROM
    assert stored_module.HIGH_FROM == weights.HIGH_FROM
    assert stored_module.MAX_SCORE == weights.MAX_SCORE
    for score in range(101):
        assert stored_module.band_of(score) == band_for(score).value


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("actor", [*HOLDERS[:1], *NOT_HOLDERS[:1]])
def test_the_page_shows_the_workers_score_and_factors(name: str, actor: Actor) -> None:
    worker = scored(name).public
    page = _page(actor, name)

    assert (page.score, page.band.value, page.max_score) == (
        worker.score,
        worker.band.value,
        worker.max_score,
    )
    assert page.verdict is not None
    assert worker.verdict is not None
    assert page.verdict.value == worker.verdict.value
    assert page.complete is worker.complete
    assert page.weights_version == worker.weights_version
    assert [f.id for f in page.factors] == [f.id for f in worker.factors]
    assert [f.max_points for f in page.factors] == [f.max_points for f in worker.factors]
    for shown, computed in zip(page.factors, worker.factors, strict=True):
        if computed.status.value != "restricted":
            assert (shown.status.value, shown.points, shown.observed, shown.evidence) == (
                computed.status.value,
                computed.points,
                computed.observed,
                computed.evidence,
            )


@pytest.mark.parametrize("name", NAMES)
def test_a_history_point_is_the_score_the_worker_stored_for_that_decision(name: str) -> None:
    worker = scored(name)
    point = history_point(_decision(name, 1), revealed=True)
    masked = history_point(_decision(name, 1), revealed=False)

    assert point.score == masked.score == worker.public.score
    assert point.band.value == worker.public.band.value
    assert point.score_with_restricted == worker.restricted.score_with_restricted
    assert masked.score_with_restricted is None
    public = {f.id: f.points for f in worker.public.factors if f.status.value != "restricted"}
    assert masked.factor_points == public
    hr = {f.id: f.points for f in worker.restricted.factors}
    assert point.factor_points == public | hr
    assert point.scored_by.kind is RiskScoredByKind.DEFAULT
    assert point.scored_by.fallback_reason == "no_flow"
    assert point.at.tzinfo is not None
    assert point.at == days_ago(1).astimezone(UTC)


def test_a_flow_decision_names_the_flow_version() -> None:
    decision = FinishedDecision(
        decided_at=days_ago(1),
        status=DecisionStatus.DECIDED,
        flow_id="simple-ueba",
        flow_version=3,
        fallback_reason=None,
        record=record(DEPARTING),
    )
    by = history_point(decision, revealed=False).scored_by
    assert (by.kind, by.flow_id, by.version) == (RiskScoredByKind.FLOW, "simple-ueba", 3)


def test_the_story_of_the_highest_score_an_analyst_can_follow() -> None:
    """u10227 (SEC-INC-48198): 62 of 100 without HR, high, review; off-hours sign-ins,
    bulk downloads and unusual places, each against the peer group; HR exists, masked."""
    page = _page(_actor(Role.ANALYST_L1), history=3)
    by_id = {f.id: f for f in page.factors}

    assert (page.score, page.band.value) == (62, "high")
    assert page.verdict is not None
    assert page.verdict.value == "review"
    assert page.provider == "builtin"
    assert page.peer_group is not None
    assert page.peer_group.label == "Client Advisory ZH, Zurich"
    assert by_id["off_hours_activity"].evidence == {"offHoursDays": 4, "peerMedian": 0}
    assert by_id["off_hours_activity"].evidence_kind is RiskEvidenceKind.SIGN_INS
    assert by_id["bulk_downloads"].points == 24
    assert by_id["bulk_downloads"].evidence_kind is RiskEvidenceKind.DATA_ACCESS
    assert by_id["unusual_sign_in_location"].points == 20
    assert by_id["malware_on_own_device"].evidence_kind is RiskEvidenceKind.ENDPOINT
    assert by_id["hr_signals"].status is RiskFactorStatus.RESTRICTED
    assert len(page.history) == 3
    assert [p.score for p in page.history] == [62, 62, 62]


@pytest.mark.parametrize("actor", NOT_HOLDERS)
def test_without_the_topic_a_masked_factor_exists_but_never_its_value(actor: Actor) -> None:
    page = _page(actor, history=2)
    (hr,) = [f for f in page.factors if f.id == "hr_signals"]

    assert hr.status is RiskFactorStatus.RESTRICTED
    assert (hr.need_to_know, hr.label, hr.max_points) == ("hr", "HR signals", 24)
    assert (hr.points, hr.observed, hr.evidence) == (None, None, None)
    assert page.restricted is not None
    assert page.restricted.masked is True
    assert page.restricted.factor_ids == ["hr_signals"]
    assert page.restricted.score_with_restricted is None
    assert page.restricted.band_with_restricted is None
    assert all(p.score_with_restricted is None for p in page.history)
    assert all("hr_signals" not in p.factor_points for p in page.history)
    text = _text(page)
    for value in HR_TEXTS:
        assert value not in text


@pytest.mark.parametrize("actor", HOLDERS)
def test_a_holder_of_the_topic_reads_the_hr_factor_and_the_full_score(actor: Actor) -> None:
    """The public score stays the public score; the full one is the restricted score."""
    page = _page(actor, history=2)
    (hr,) = [f for f in page.factors if f.id == "hr_signals"]

    assert hr.status is RiskFactorStatus.OBSERVED
    assert (hr.points, hr.observed) == (16, "In notice period, no role change")
    assert hr.evidence == {"noticePeriod": 1, "roleChange": 0}
    assert hr.need_to_know == "hr"
    assert page.score == 62
    assert page.restricted is not None
    assert page.restricted.masked is False
    assert page.restricted.score_with_restricted == 78
    assert page.restricted.band_with_restricted is not None
    assert page.restricted.band_with_restricted.value == "high"
    assert [p.score_with_restricted for p in page.history] == [78, 78]
    assert all(p.factor_points["hr_signals"] == 16 for p in page.history)


def _c14() -> CompiledRbac:
    """The demo change C14: ``needToKnow.hr.grantedToTeams: [insider-risk]``."""
    before = b"    grantedToTeams: [] #"
    documents = dict(baseline_documents())
    line = next(x for x in documents["attributes"].splitlines() if x.startswith(before))
    documents["attributes"] = documents["attributes"].replace(
        line, line.replace(before, b"    grantedToTeams: [insider-risk] #"), 1
    )
    return compile_rbac(documents)


def test_c14_insider_risk_reads_hr_auditor_and_soc_l1_stay_masked() -> None:
    """CONFIG_SUMMARY "The first change": pfrei (Insider Risk) reads it unmasked, an
    auditor and SOC L1 still get it masked; the same masking as ``getEntity``."""
    c14 = _c14()
    pfrei = _actor(Role.ANALYST_L2, groups=frozenset({"insider-risk"}))
    with use_policy(c14.policy), use_attributes(c14.attributes):
        lead = _page(pfrei)
        auditor = _page(_actor(Role.AUDITOR, groups=frozenset({"insider-risk"})))
        soc_l1 = _page(_actor(Role.ANALYST_L1, groups=frozenset({"soc-l1"})))
    assert lead.restricted is not None
    assert lead.restricted.masked is False
    for masked in (auditor, soc_l1):
        assert masked.restricted is not None
        assert masked.restricted.masked is True
        assert "notice period" not in _text(masked).lower()


def test_a_malformed_or_masked_envelope_shows_nothing() -> None:
    marker: JsonValue = {"restricted": True, "needToKnow": "hr", "masked": True}
    assert stored_restricted(marker) is None
    assert stored_restricted({"restricted": True, "needToKnow": "hr"}) is None
    assert stored_restricted("x") is None


def test_an_unparsable_score_is_no_score() -> None:
    assert stored_score({"score": 14}) is None
    assert stored_score(None) is None
    good = attributes(DEPARTING)["ueba"]
    assert isinstance(good, dict)
    assert stored_score({**good, "score": 101}) is None


def test_an_overlay_score_names_its_product_and_has_no_history() -> None:
    public = attributes(DEPARTING)["ueba"]
    assert isinstance(public, dict)
    stored = StoredScore.model_validate({**public, "mode": "overlay", "source": "exabeam"})
    page = risk_score(
        stored, None, has_envelope=False, envelope_topic=None, decisions=[_decision(DEPARTING, 1)]
    )
    assert page.provider == "exabeam"
    assert (page.scored_by.kind, page.scored_by.connector_id) == (
        RiskScoredByKind.PRODUCT,
        "exabeam",
    )
    assert page.history == []
    assert {f.evidence_kind for f in page.factors} == {RiskEvidenceKind.OTHER}


def test_the_answer_validates_against_the_contract() -> None:
    page = _page(_actor(Role.ANALYST_L1), history=3)
    answer = UserRisk(
        user_id="u10227",
        entity_id="user:u10227",
        display_name="Demo Employee C (u10227)",
        scores=[page],
    )
    assert UserRisk.model_validate_json(answer.model_dump_json(by_alias=True)) == answer


def test_the_case_carries_the_public_factors_and_never_an_hr_value() -> None:
    """The service builds the case from the public score only, whoever asks. Its title
    carries the prefix AN-022's IRG1 check reads: such an incident is never an insider
    case's trigger."""
    page = _page(_actor(Role.ANALYST_L2, grants=frozenset({HR_GRANT})))
    public = _page(_actor(Role.ANALYST_L2))
    text = case_description("user:u10227", "Bulk export after the resignation.", public)

    assert page.restricted is not None
    assert page.restricted.masked is False
    assert "Bulk export after the resignation." in text
    assert "**62 of 100**, high, review" in text
    assert "| Bulk downloads or staging | 24 | 24 |" in text
    assert "| HR signals | restricted | 24 | Restricted (hr need-to-know)" in text
    assert "Client Advisory ZH, Zurich" in text
    for value in HR_TEXTS:
        assert value not in text
    assert "possible account compromise" in text
    assert "not an insider risk case" in text
    assert case_title("Demo Employee C (u10227)", public) == (
        "UEBA risk: possible account compromise of Demo Employee C (u10227), scores 62 of 100 "
        "(high)"
    )
    assert names_ueba_title(case_title("Demo Employee C (u10227)", public))


def test_case_values_are_escaped_as_plain_text() -> None:
    """The row keeps its four cells: the escaped pipe is no separator."""
    public = _page(_actor(Role.ANALYST_L2))
    factors = [
        f.model_copy(update={"observed": "a | b [x](javascript:y) <b>"})
        if f.id == "bulk_downloads"
        else f
        for f in public.factors
    ]
    text = case_description("user:u10227", "Why", public.model_copy(update={"factors": factors}))
    (row,) = [line for line in text.splitlines() if line.startswith("| Bulk")]
    assert "a \\| b \\[x\\](javascript:y) \\<b\\>" in row
    assert row.count(" | ") == 3
