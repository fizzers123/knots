"""The read shadow waiver (AN-048, ADR 0018 K7 amendment of 2026-11-20): when it applies,
who requests and decides it (the promotion's four eyes, never the requester, NFR-05), and
what the gate does with it (only the read or request shadow, only while it binds)."""

from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta

import pytest
from test_notebooks import (
    ACT,
    ADMIN1,
    ADMIN2,
    ADMIN3,
    BRONZE,
    CONTRIBUTOR,
    PAIR,
    PFREI,
    PROD_ROW_ID,
    REQUESTS,
    SILVER,
    T0,
    WAIVER,
    facts,
    gate,
    promote,
    unfilled,
)

from vibesoar_contracts.connector_content import ConnectorVersionStatus
from vibesoar_contracts.notebooks import (
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookRefusal,
    ShadowWaiverDecision,
    ShadowWaiverDecisionKind,
    ShadowWaiverRequest,
    ShadowWaiverStatus,
)
from vibesoar_policy.notebooks import (
    NotebookVersionFacts,
    ShadowWaiverFacts,
    endpoint_pair,
    shadow_waiver_decision_allowed,
    shadow_waiver_eligibility,
    shadow_waiver_request_allowed,
    waiver_binds,
)

N = NotebookGateCheckName
G = NotebookGateRefusal
R = NotebookRefusal
REASON = "The root-relative version reads the bank's own TAXII server; CHG-48412."
NOTE = "Reviewed: the TEST scenarios pass at the OpenCTI-like API root."
SAME = endpoint_pair(
    prod_instance="deployment:mock-world",
    candidate_instance="deployment:mock-world",
    prod_api_root="/taxii/api1",
    candidate_api_root="/taxii/api1",
)


def request_body(f: NotebookVersionFacts, **changes: object) -> ShadowWaiverRequest:
    assert f.connector is not None
    assert f.endpoints is not None
    body: dict[str, object] = {
        "reason": REASON,
        "prodVersion": f.connector.prod_version,
        "prodEndpointSha256": f.endpoints.prod_sha256,
        "candidateEndpointSha256": f.endpoints.candidate_sha256,
        **changes,
    }
    return ShadowWaiverRequest.model_validate(body)


def decision(
    kind: ShadowWaiverDecisionKind = ShadowWaiverDecisionKind.APPROVE,
) -> ShadowWaiverDecision:
    return ShadowWaiverDecision(decision=kind, note=NOTE)


PENDING = replace(WAIVER, status=ShadowWaiverStatus.REQUESTED, decided_by=None, decided_at=None)


def test_the_pair_tells_an_api_root_and_an_instance_change_apart() -> None:
    """The hashes are of the canonical form: no URL in the contract."""
    assert PAIR.changed
    assert PAIR.api_root_changed
    assert PAIR.instance_changed
    assert not SAME.changed
    assert not SAME.api_root_changed
    assert not SAME.instance_changed
    root_only = endpoint_pair(
        prod_instance="x", candidate_instance="x", prod_api_root="/a", candidate_api_root=""
    )
    assert root_only.changed
    assert root_only.api_root_changed
    assert not root_only.instance_changed
    contract = PAIR.to_contract()
    assert "bank.example" not in contract.model_dump_json()


@pytest.mark.parametrize("base", [BRONZE, REQUESTS], ids=["intake", "requests"])
def test_an_approved_waiver_that_binds_passes_the_shadow_and_names_itself(
    base: NotebookVersionFacts,
) -> None:
    """Every other check is the one without the waiver."""
    without = unfilled(base)
    assert gate(ADMIN2, without).refusals == {G.SHADOW_INSUFFICIENT}
    waived = unfilled(base, WAIVER)
    result = gate(ADMIN2, waived, promote(waived))
    assert result.allowed, [(c.name.value, c.refusal) for c in result.checks]
    shadow = result.check(N.SHADOW)
    assert shadow.passed
    assert not shadow.waived
    assert shadow.waiver is not None
    assert (shadow.waiver.requested_by, shadow.waiver.approved_by) == ("admin3", "admin2")
    others = [c for c in result.checks if c.name is not N.SHADOW]
    assert others == [
        c for c in gate(ADMIN2, without, promote(without)).checks if c.name is not N.SHADOW
    ]


def test_a_shadow_that_filled_on_its_own_never_shows_a_waiver() -> None:
    f = replace(unfilled(BRONZE, WAIVER), connector=BRONZE.connector)
    shadow = gate(ADMIN2, f).check(N.SHADOW)
    assert shadow.passed
    assert shadow.waiver is None


OTHER_PAIR = endpoint_pair(
    prod_instance="deployment:mock-world",
    candidate_instance="https://other.bank.example/taxii2/root/",
    prod_api_root="/taxii/api1",
    candidate_api_root="",
)
STALE: dict[str, Callable[[NotebookVersionFacts], NotebookVersionFacts]] = {
    "prod-changed": lambda f: replace(f, prod_version_id="00000000-0000-4000-8000-0000000000d5"),
    "redeployed": lambda f: replace(f, deployed_at=T0 + timedelta(days=1)),
    "other-row": lambda f: replace(f, version_row_id="00000000-0000-4000-8000-0000000000d4"),
    "endpoint-changed": lambda f: replace(f, endpoints=OTHER_PAIR),
    "endpoint-unreadable": lambda f: replace(f, endpoints=None),
}


@pytest.mark.parametrize("change", sorted(STALE))
def test_a_waiver_that_no_longer_binds_refuses_stale(change: str) -> None:
    f = STALE[change](unfilled(BRONZE, WAIVER))
    result = gate(ADMIN2, f, promote(f))
    assert result.refusals == {G.SHADOW_WAIVER_STALE}
    shadow = result.check(N.SHADOW)
    assert shadow.waiver is not None
    assert shadow.waiver.id == WAIVER.waiver_id


@pytest.mark.parametrize("approver", ["admin1", "admin4"], ids=["author-deployer", "contributor"])
def test_a_waiver_its_approver_could_not_give_counts_nowhere(approver: str) -> None:
    f = unfilled(BRONZE, replace(WAIVER, decided_by=approver))
    assert f.connector is not None
    f = replace(
        f,
        flow=replace(f.flow, contributor_ids=frozenset({"admin1", "admin4"})),
        connector=replace(f.connector, contributor_ids=frozenset({"admin1", "admin4"})),
    )
    assert gate(ADMIN2, f).refusals == {G.SHADOW_WAIVER_STALE}


@pytest.mark.parametrize("status", [ShadowWaiverStatus.REQUESTED, ShadowWaiverStatus.REJECTED])
def test_an_open_or_rejected_waiver_changes_nothing(status: ShadowWaiverStatus) -> None:
    f = unfilled(BRONZE, replace(WAIVER, status=status))
    result = gate(ADMIN2, f)
    assert result.refusals == {G.SHADOW_INSUFFICIENT}
    assert result.check(N.SHADOW).waiver is None


def test_the_promoter_is_never_the_waivers_requester() -> None:
    """The author and the deployer stay refused as before."""
    f = unfilled(BRONZE, WAIVER)
    own = gate(ADMIN3, f, promote(f))
    assert own.refusals == {G.OWN_WAIVER_REQUEST}
    assert own.check(N.FOUR_EYES).refusal is G.OWN_WAIVER_REQUEST
    assert gate(ADMIN1, f, promote(f)).check(N.FOUR_EYES).refusal is G.OWN_COMMIT


def test_no_waiver_of_the_plan_shadow_or_any_other_check() -> None:
    """A failing scenario stays failing with an approved waiver."""
    assert ACT.connector is not None
    act = replace(
        ACT,
        connector=replace(ACT.connector, shadow_runs=()),
        version_row_id=WAIVER.version_row_id,
        deployed_at=T0,
        prod_version_id=PROD_ROW_ID,
        endpoints=PAIR,
        shadow_waivers=(WAIVER,),
    )
    assert gate(ADMIN2, act).check(N.SHADOW).waiver is None
    assert shadow_waiver_eligibility(act) is R.WAIVER_NOT_APPLICABLE
    silver = replace(SILVER, shadow_waivers=(WAIVER,), endpoints=PAIR)
    assert shadow_waiver_eligibility(silver) is R.WAIVER_NOT_APPLICABLE
    f = unfilled(BRONZE, WAIVER)
    assert f.connector is not None
    failing = replace(f, connector=replace(f.connector, scenario_runs=()))
    assert G.SCENARIOS_MISSING in gate(ADMIN2, failing).refusals


def test_eligibility_is_deny_by_default() -> None:
    f = unfilled(BRONZE)
    assert shadow_waiver_eligibility(f) is None
    assert shadow_waiver_eligibility(replace(f, endpoints=SAME)) is R.ENDPOINT_UNCHANGED
    assert shadow_waiver_eligibility(replace(f, endpoints=None)) is R.ENDPOINT_UNCHANGED
    assert f.connector is not None
    first = replace(f, connector=replace(f.connector, prod_version=None), prod_version_id=None)
    assert shadow_waiver_eligibility(first) is R.WAIVER_NOT_APPLICABLE
    validated = replace(f, connector=replace(f.connector, status=ConnectorVersionStatus.VALIDATED))
    assert shadow_waiver_eligibility(validated) is R.NOT_IN_TEST
    assert shadow_waiver_eligibility(replace(f, deployed_at=None)) is R.NOT_IN_TEST


def test_a_platform_admin_requests_with_a_reason_and_the_pair_they_saw() -> None:
    """The deployer may request too."""
    f = unfilled(BRONZE)
    assert shadow_waiver_request_allowed(ADMIN1, f, request_body(f)).allowed
    assert shadow_waiver_request_allowed(ADMIN3, f, request_body(f)).allowed


def test_the_request_is_refused_for_an_unchanged_endpoint() -> None:
    f = replace(unfilled(BRONZE), endpoints=SAME)
    body = ShadowWaiverRequest(
        reason=REASON,
        prod_version=1,
        prod_endpoint_sha256=SAME.prod_sha256,
        candidate_endpoint_sha256=SAME.candidate_sha256,
    )
    assert shadow_waiver_request_allowed(ADMIN3, f, body).refusal is R.ENDPOINT_UNCHANGED


def test_the_request_is_refused_without_a_reason_a_rule_or_a_fresh_view() -> None:
    f = unfilled(BRONZE)
    missing = ShadowWaiverRequest.model_construct(
        reason="   ",
        prod_version=1,
        prod_endpoint_sha256=PAIR.prod_sha256,
        candidate_endpoint_sha256=PAIR.candidate_sha256,
    )
    assert shadow_waiver_request_allowed(ADMIN3, f, missing).refusal is R.JUSTIFICATION_MISSING
    assert shadow_waiver_request_allowed(PFREI, f, request_body(f)).refusal is R.NO_RULE
    stale = request_body(f, prodVersion=7)
    assert shadow_waiver_request_allowed(ADMIN3, f, stale).refusal is R.WAIVER_STALE
    other = request_body(f, candidateEndpointSha256="0" * 64)
    assert shadow_waiver_request_allowed(ADMIN3, f, other).refusal is R.WAIVER_STALE


@pytest.mark.parametrize("status", [ShadowWaiverStatus.REQUESTED, ShadowWaiverStatus.APPROVED])
def test_one_open_or_approved_waiver_per_binding(status: ShadowWaiverStatus) -> None:
    f = unfilled(BRONZE, replace(WAIVER, status=status))
    assert shadow_waiver_request_allowed(ADMIN3, f, request_body(f)).refusal is R.WAIVER_EXISTS
    rejected = unfilled(BRONZE, replace(WAIVER, status=ShadowWaiverStatus.REJECTED))
    assert shadow_waiver_request_allowed(ADMIN3, rejected, request_body(rejected)).allowed


def test_a_second_platform_admin_approves() -> None:
    f = unfilled(BRONZE, PENDING)
    assert waiver_binds(f, PENDING)
    assert shadow_waiver_decision_allowed(ADMIN2, f, PENDING, decision()).allowed


@pytest.mark.parametrize("kind", list(ShadowWaiverDecisionKind))
def test_the_requester_never_decides(kind: ShadowWaiverDecisionKind) -> None:
    f = unfilled(BRONZE, PENDING)
    refused = shadow_waiver_decision_allowed(ADMIN3, f, PENDING, decision(kind))
    assert refused.refusal is R.OWN_WAIVER_REQUEST


def test_an_admin_never_approves_their_own_change() -> None:
    """The promotion's four eyes, exactly: the author, a contributor and the deployer."""
    f = unfilled(BRONZE, PENDING)
    assert f.connector is not None
    f = replace(
        f,
        flow=replace(f.flow, contributor_ids=frozenset({"admin1", "admin4"})),
        connector=replace(f.connector, contributor_ids=frozenset({"admin1", "admin4"})),
    )
    assert shadow_waiver_decision_allowed(ADMIN1, f, PENDING, decision()).refusal is R.OWN_COMMIT
    contributor = shadow_waiver_decision_allowed(CONTRIBUTOR, f, PENDING, decision())
    assert contributor.refusal is R.OWN_CONTRIBUTION
    assert f.connector is not None
    deployed = replace(
        f,
        flow=replace(f.flow, deployed_by="admin2"),
        connector=replace(f.connector, deployed_by="admin2"),
    )
    own = shadow_waiver_decision_allowed(ADMIN2, deployed, PENDING, decision())
    assert own.refusal is R.OWN_DEPLOYMENT


def test_who_has_no_promotion_right_decides_nothing() -> None:
    f = unfilled(BRONZE, PENDING)
    assert shadow_waiver_decision_allowed(PFREI, f, PENDING, decision()).refusal is R.NO_RULE


def test_a_decided_or_stale_waiver_is_not_approved() -> None:
    """A stale request may still be closed by a rejection."""
    f = unfilled(BRONZE, WAIVER)
    assert shadow_waiver_decision_allowed(ADMIN2, f, WAIVER, decision()).refusal is R.WAIVER_DECIDED
    moved = replace(
        unfilled(BRONZE, PENDING), prod_version_id="00000000-0000-4000-8000-0000000000d5"
    )
    assert (
        shadow_waiver_decision_allowed(ADMIN2, moved, PENDING, decision()).refusal is R.WAIVER_STALE
    )
    unchanged = replace(unfilled(BRONZE, PENDING), endpoints=SAME)
    refused = shadow_waiver_decision_allowed(ADMIN2, unchanged, PENDING, decision())
    assert refused.refusal is R.ENDPOINT_UNCHANGED
    reject = decision(ShadowWaiverDecisionKind.REJECT)
    assert shadow_waiver_decision_allowed(ADMIN2, moved, PENDING, reject).allowed


def test_a_decision_without_a_note_is_refused() -> None:
    f = unfilled(BRONZE, PENDING)
    body = ShadowWaiverDecision.model_construct(decision=ShadowWaiverDecisionKind.APPROVE, note="")
    refused = shadow_waiver_decision_allowed(ADMIN2, f, PENDING, body)
    assert refused.refusal is R.JUSTIFICATION_MISSING


def test_a_waiver_of_another_version_row_is_the_wrong_resource() -> None:
    f = unfilled(BRONZE)
    other: ShadowWaiverFacts = replace(
        PENDING, version_row_id="00000000-0000-4000-8000-0000000000d3"
    )
    refused = shadow_waiver_decision_allowed(ADMIN2, f, other, decision())
    assert refused.refusal is R.WRONG_RESOURCE


def test_every_kind_but_bronze_is_never_eligible() -> None:
    for kind in NotebookKind:
        f = facts(kind)
        if f.connector is None or kind not in (
            NotebookKind.BRONZE_INTAKE,
            NotebookKind.BRONZE_REQUESTS,
        ):
            bound = replace(f, endpoints=PAIR, deployed_at=T0, prod_version_id=PROD_ROW_ID)
            assert shadow_waiver_eligibility(bound) is R.WAIVER_NOT_APPLICABLE, kind
