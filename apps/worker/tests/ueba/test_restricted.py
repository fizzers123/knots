"""Acceptance: HR signals are only visible to roles with HR need-to-know (NFR-07)."""

import json
from datetime import UTC, date, datetime

import pytest

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Classification, Role
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import baseline_documents, compile_rbac
from vibesoar_policy.model import Actor
from vibesoar_worker.ueba import HR_GRANT, may_read, redact_attributes, score_all
from vibesoar_worker.ueba.models import (
    RESTRICTED_ATTRIBUTE,
    UEBA_ATTRIBUTE,
    DirectoryUser,
    HrSignal,
    HrSignalKind,
    Observations,
)

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=UTC)


def _attributes_with_notice_period() -> dict[str, JsonValue]:
    observations = Observations(
        collected_at=NOW,
        users=[DirectoryUser(user_id="msteiner", display_name="M", department="Finance")],
        sign_ins=[],
        file_activity=[],
        hr_signals=[
            HrSignal(
                user_id="msteiner",
                kind=HrSignalKind.NOTICE_PERIOD,
                effective_from=date(2026, 10, 1),
            )
        ],
        malware_alerts=[],
    )
    scored = score_all(observations, NOW)[0]
    return {
        "department": "Finance",
        UEBA_ATTRIBUTE: scored.public.model_dump(mode="json", by_alias=True),
        RESTRICTED_ATTRIBUTE: scored.restricted.model_dump(mode="json", by_alias=True),
    }


def _actor(
    *roles: Role,
    grants: frozenset[str] = frozenset(),
    clearance: Classification = Classification.CONFIDENTIAL,
    groups: frozenset[str] = frozenset(),
) -> Actor:
    return Actor(
        user_id="someone",
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=clearance,
        grants=grants,
    )


HR_READER = _actor(Role.INCIDENT_RESPONDER, grants=frozenset({HR_GRANT}))


def test_the_public_attribute_never_contains_hr_signals() -> None:
    public = json.dumps(_attributes_with_notice_period()[UEBA_ATTRIBUTE])
    assert "notice" not in public.lower()
    attributes = _attributes_with_notice_period()
    ueba = attributes[UEBA_ATTRIBUTE]
    assert isinstance(ueba, dict)
    public_score_without_the_16_hr_points = 0
    assert ueba["score"] == public_score_without_the_16_hr_points
    factors = ueba["factors"]
    assert isinstance(factors, list)
    hr = [f for f in factors if isinstance(f, dict) and f["id"] == "hr_signals"]
    assert hr == [
        {
            "id": "hr_signals",
            "label": "HR signals",
            "status": "restricted",
            "observed": None,
            "evidence": None,
            "points": None,
            "maxPoints": 24,
        }
    ]


def test_the_envelope_is_confidential_with_hr_need_to_know() -> None:
    """Employee data, not client-identifying data (ADR 0017 C14): `confidential`, and
    still restricted to the need-to-know topic `hr`."""
    envelope = _attributes_with_notice_period()[RESTRICTED_ATTRIBUTE]
    assert isinstance(envelope, dict)
    assert (envelope["restricted"], envelope["classification"], envelope["needToKnow"]) == (
        True,
        "confidential",
        "hr",
    )
    assert envelope["scoreWithRestricted"] == 16


def test_hr_need_to_know_reader_sees_the_signals() -> None:
    redacted = redact_attributes(_attributes_with_notice_period(), HR_READER)
    assert redacted == _attributes_with_notice_period()
    assert "In notice period" in json.dumps(redacted[RESTRICTED_ATTRIBUTE])


@pytest.mark.parametrize(
    "subject",
    [
        pytest.param(_actor(Role.ANALYST_L2), id="analyst without grant"),
        pytest.param(_actor(Role.INCIDENT_RESPONDER, Role.APPROVER), id="responder without grant"),
        pytest.param(
            _actor(
                Role.ANALYST_L2, grants=frozenset({HR_GRANT}), clearance=Classification.INTERNAL
            ),
            id="grant without confidential clearance",
        ),
        pytest.param(_actor(Role.AUDITOR, grants=frozenset({HR_GRANT})), id="auditor"),
        pytest.param(_actor(Role.PLATFORM_ADMIN, grants=frozenset({HR_GRANT})), id="admin"),
        pytest.param(_actor(grants=frozenset({HR_GRANT})), id="no role"),
        pytest.param(
            _actor(Role.ANALYST_L2, grants=frozenset({"need-to-know:finance"})), id="other topic"
        ),
    ],
)
def test_everyone_else_gets_a_masked_marker(subject: Actor) -> None:
    attributes = _attributes_with_notice_period()
    redacted = redact_attributes(attributes, subject)
    assert redacted[RESTRICTED_ATTRIBUTE] == {
        "restricted": True,
        "needToKnow": "hr",
        "masked": True,
    }
    assert redacted[UEBA_ATTRIBUTE] == attributes[UEBA_ATTRIBUTE]
    assert redacted["department"] == "Finance"
    assert "notice" not in json.dumps(redacted).lower()


@pytest.mark.parametrize(
    "envelope",
    [
        {"restricted": True, "classification": "cid", "data": "x"},
        {"restricted": True, "needToKnow": "hr", "classification": "secret", "data": "x"},
        {"restricted": True, "needToKnow": "", "classification": "cid", "data": "x"},
    ],
)
def test_malformed_envelopes_are_masked_even_for_hr_readers(
    envelope: dict[str, JsonValue],
) -> None:
    assert not may_read(HR_READER, envelope)
    redacted = redact_attributes({"x": envelope}, HR_READER)
    assert redacted["x"] != envelope


def test_redaction_does_not_change_the_input() -> None:
    attributes = _attributes_with_notice_period()
    before = json.dumps(attributes, sort_keys=True)
    redact_attributes(attributes, _actor(Role.ANALYST_L1))
    assert json.dumps(attributes, sort_keys=True) == before


def _c14() -> CompiledRbac:
    """Demo version 2 (C14): `needToKnow.hr.grantedToTeams: [insider-risk]`."""
    documents = dict(baseline_documents())
    documents["attributes"] = documents["attributes"].replace(
        b"    grantedToTeams: [] #", b"    grantedToTeams: [insider-risk] #", 1
    )
    return compile_rbac(documents)


def test_a_confidential_reader_outside_the_holding_team_still_gets_it_masked() -> None:
    """C14 with the confidential envelope: Insider Risk reads it with `confidential`
    clearance; a `confidential`-cleared reader of another team, an auditor and a member
    without clearance still get the masked marker. Under the shipped baseline no team
    holds the topic."""
    c14 = _c14()
    attributes = _attributes_with_notice_period()
    insider = _actor(Role.ANALYST_L2, groups=frozenset({"insider-risk"}))
    soc = _actor(Role.ANALYST_L2, Role.INCIDENT_RESPONDER, groups=frozenset({"soc-l2"}))
    masked = {"restricted": True, "needToKnow": "hr", "masked": True}
    with use_policy(c14.policy), use_attributes(c14.attributes):
        assert redact_attributes(attributes, insider) == attributes
        assert redact_attributes(attributes, soc)[RESTRICTED_ATTRIBUTE] == masked
        auditor = _actor(Role.AUDITOR, groups=frozenset({"insider-risk"}))
        assert redact_attributes(attributes, auditor)[RESTRICTED_ATTRIBUTE] == masked
        internal = _actor(
            Role.ANALYST_L2, groups=frozenset({"insider-risk"}), clearance=Classification.INTERNAL
        )
        assert redact_attributes(attributes, internal)[RESTRICTED_ATTRIBUTE] == masked
    assert redact_attributes(attributes, insider)[RESTRICTED_ATTRIBUTE] == masked
