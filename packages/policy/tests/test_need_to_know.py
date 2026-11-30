"""Need-to-know envelopes in entity attributes (NFR-07): who reads ``uebaHr``."""

import pytest
from pydantic import JsonValue

from vibesoar_contracts.enums import Classification, Role
from vibesoar_policy import (
    HR_GRANT,
    Actor,
    may_read,
    readable_entity_grants,
    redact,
    redact_attributes,
)
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import baseline_documents, compile_rbac

ENVELOPE: dict[str, JsonValue] = {
    "restricted": True,
    "classification": "cid",
    "needToKnow": "hr",
    "factors": [{"id": "hr_signals", "observed": "In notice period"}],
}
MASKED: dict[str, JsonValue] = {"restricted": True, "needToKnow": "hr", "masked": True}


def _actor(*roles: Role, grants: frozenset[str] = frozenset(), cid: bool = True) -> Actor:
    return Actor(
        user_id="someone",
        roles=frozenset(roles),
        max_classification=Classification.CID if cid else Classification.CONFIDENTIAL,
        grants=grants,
    )


@pytest.mark.parametrize(
    "role", [Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.APPROVER]
)
def test_working_role_with_grant_and_clearance_reads(role: Role) -> None:
    subject = _actor(role, grants=frozenset({HR_GRANT}))
    result = redact({"uebaHr": ENVELOPE, "department": "Finance"}, subject)
    assert result.attributes == {"uebaHr": ENVELOPE, "department": "Finance"}
    assert result.revealed == ("uebaHr",)


@pytest.mark.parametrize(
    "subject",
    [
        pytest.param(_actor(Role.ANALYST_L1), id="analyst_l1 without grant"),
        pytest.param(_actor(Role.ANALYST_L2), id="analyst_l2 without grant"),
        pytest.param(_actor(Role.INCIDENT_RESPONDER), id="responder without grant"),
        pytest.param(_actor(Role.APPROVER), id="approver without grant"),
        pytest.param(_actor(Role.AUDITOR, grants=frozenset({HR_GRANT})), id="auditor"),
        pytest.param(_actor(Role.PLATFORM_ADMIN, grants=frozenset({HR_GRANT})), id="admin"),
        pytest.param(_actor(grants=frozenset({HR_GRANT})), id="no role"),
        pytest.param(
            _actor(Role.ANALYST_L2, grants=frozenset({HR_GRANT}), cid=False), id="no clearance"
        ),
        pytest.param(
            _actor(Role.ANALYST_L2, grants=frozenset({"need-to-know:finance"})), id="other topic"
        ),
    ],
)
def test_everyone_else_gets_the_masked_marker(subject: Actor) -> None:
    result = redact({"uebaHr": ENVELOPE, "department": "Finance"}, subject)
    assert result.attributes == {"uebaHr": MASKED, "department": "Finance"}
    assert result.revealed == ()
    assert not may_read(subject, ENVELOPE)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param({"classification": "cid", "needToKnow": "hr", "x": 1}, id="no flag"),
        pytest.param({"restricted": "true", "needToKnow": "hr", "classification": "cid"}, id="str"),
        pytest.param("In notice period", id="plain string"),
        pytest.param({"restricted": True, "needToKnow": "hr", "classification": "x"}, id="class"),
    ],
)
def test_uebahr_is_masked_for_everyone_when_malformed(value: JsonValue) -> None:
    reader = _actor(Role.INCIDENT_RESPONDER, grants=frozenset({HR_GRANT}))
    result = redact({"uebaHr": value}, reader)
    masked = result.attributes["uebaHr"]
    assert isinstance(masked, dict)
    assert masked["masked"] is True
    assert "notice" not in str(masked).lower()
    assert result.revealed == ()


def test_other_restricted_envelopes_follow_the_same_rule() -> None:
    envelope: dict[str, JsonValue] = {
        "restricted": True,
        "classification": "confidential",
        "needToKnow": "legal",
        "case": "x",
    }
    legal = _actor(Role.ANALYST_L2, grants=frozenset({"need-to-know:legal"}), cid=False)
    assert redact_attributes({"legalHold": envelope}, legal) == {"legalHold": envelope}
    assert redact_attributes({"legalHold": envelope}, _actor(Role.ANALYST_L2)) == {
        "legalHold": {"restricted": True, "needToKnow": "legal", "masked": True}
    }


def test_redaction_never_changes_the_input() -> None:
    attributes: dict[str, JsonValue] = {"uebaHr": dict(ENVELOPE)}
    redact(attributes, _actor(Role.ANALYST_L1))
    assert attributes == {"uebaHr": ENVELOPE}


def test_entity_grants_need_a_business_role_and_an_entity_kind() -> None:
    grants = frozenset(
        {
            "share:SRV-Finance-Payroll",
            "ticket:SEC-INC-1",
            "reveal:ticket:SEC-INC-1",
            HR_GRANT,
            "nonsense:x",
            "user:",
        }
    )
    assert readable_entity_grants(_actor(Role.ANALYST_L2, grants=grants)) == {
        "share:srv-finance-payroll"
    }
    assert readable_entity_grants(_actor(Role.PLATFORM_ADMIN, grants=grants)) == frozenset()
    assert readable_entity_grants(_actor(grants=grants)) == frozenset()


HR_ENVELOPE: dict[str, JsonValue] = {**ENVELOPE, "classification": "confidential"}
"""What UEBA stores: employee data, `confidential` (the user's decision on C14), for a team
that holds the topic (ADR 0017 C14, CF-040)."""
HR_BEFORE = b"    grantedToTeams: [] #"
HR_AFTER = b"    grantedToTeams: [insider-risk] #"


def _c14() -> CompiledRbac:
    documents = dict(baseline_documents())
    line = next(x for x in documents["attributes"].splitlines() if x.startswith(HR_BEFORE))
    documents["attributes"] = documents["attributes"].replace(
        line, line.replace(HR_BEFORE, HR_AFTER), 1
    )
    return compile_rbac(documents)


def _member(*roles: Role, groups: frozenset[str] = frozenset({"insider-risk"})) -> Actor:
    return Actor(
        user_id="pfrei",
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=Classification.CONFIDENTIAL,
    )


def test_a_team_that_holds_the_topic_reads_under_the_active_version() -> None:
    """v2 (C14): Insider Risk holds `hr`; the version must be the active one. The shipped
    baseline grants no team."""
    c14 = _c14()
    lead = _member(Role.ANALYST_L2)
    assert not may_read(lead, HR_ENVELOPE)
    with use_policy(c14.policy), use_attributes(c14.attributes):
        assert may_read(lead, HR_ENVELOPE)
        assert redact({"uebaHr": HR_ENVELOPE}, lead).revealed == ("uebaHr",)
    assert not may_read(lead, HR_ENVELOPE)


def test_a_team_grant_never_lifts_roles_clearance_or_membership() -> None:
    """G2 and G13 hold for a team's topic as for a grant. A `cid` envelope still needs
    `cid` clearance, whoever holds the topic."""
    c14 = _c14()
    with use_policy(c14.policy), use_attributes(c14.attributes):
        assert not may_read(_member(Role.ANALYST_L2, groups=frozenset({"soc-l2"})), HR_ENVELOPE)
        assert not may_read(_member(Role.AUDITOR), HR_ENVELOPE)
        assert not may_read(_member(Role.PLATFORM_ADMIN), HR_ENVELOPE)
        internal = Actor(
            user_id="pfrei",
            roles=frozenset({Role.ANALYST_L2}),
            group_ids=frozenset({"insider-risk"}),
            max_classification=Classification.INTERNAL,
        )
        assert not may_read(internal, HR_ENVELOPE)
        assert not may_read(_member(Role.ANALYST_L2), ENVELOPE)
