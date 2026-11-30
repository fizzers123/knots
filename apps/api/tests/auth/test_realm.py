"""The Keycloak realm export matches the issue: users, roles, TOTP, timeouts, client."""

import json
from pathlib import Path

import pytest
from pydantic import JsonValue

from vibesoar_contracts.enums import Role
from vibesoar_policy.active import use_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.policy_set import PolicySet
from vibesoar_policy.roles import default_role, requires_step_up

REALM_FILE = Path(__file__).parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"

VIBESOAR_USERS = {
    "rkeller": (
        ["employee", "analyst_l1", "analyst_l2", "incident_responder"],
        ["soc-l2", "malware-analysis"],
    ),
    "avogel": (["analyst_l1"], ["soc-l1"]),
    "msteiner": (["approver", "auditor"], ["network-security"]),
    "rhuber": (["approver"], ["finance"]),
    "auditor1": (["auditor"], ["internal-audit"]),
    "admin1": (["platform_admin"], ["platform"]),
}
"""LV-040 R8: eligibility, so one login covers a shift as several roles (``rkeller``)."""

KNOTS_USERS = {
    "pfrei": (
        ["analyst_l2", "incident_responder", "soc_lead"],
        ["soc-l2", "soc-leads", "insider-risk"],
    ),
    "kzimmermann": (["soc_lead"], ["soc-leads"]),
    "admin2": (["platform_admin"], ["platform"]),
    "jmeier": (["employee"], ["finance"]),
    "tmeyer": (["employee"], ["finance"]),
    "droth": (["employee"], ["finance"]),
    "nammann": (["employee"], []),
}
"""KNOTS (KN-003)."""

RBAC_OWNER_TEAM = {"sbrunner": (["approver"], ["ciso-office"])}
"""CF-001 (ADR 0017, C1): the owner team of RBAC changes (VIBESOAR_CONFIG_OWNER_GROUP)."""

PLAYWRIGHT_OPERATORS = {
    "bfrei": (["analyst_l2"], ["network-security", "vulnerability-management"]),
    "lhofer": (["analyst_l1"], ["iam", "service-desk"]),
    "ulehmann": (["employee"], ["finance"]),
}
"""LV-022: logins for the Playwright operators."""

DPO_TEAMS = {
    "nmarti": (["approver"], ["dpo-ch"]),
    "abrunold": (["approver"], ["dpo-ch"]),
    "lschmit": (["approver"], ["dpo-eu"]),
    "pwagner": (["approver"], ["dpo-eu"]),
}
"""AN-015 (ADR 0028 PD7): the DPO teams, each approver in their DPO team only."""

HR_AND_LEGAL = {
    "hbaer": (["hr_case_officer"], ["hr-er"]),
    "ylang": (["legal_counsel"], ["legal"]),
    "mkessler": (["legal_counsel"], ["legal"]),
}
"""AN-026 (ADR 0029 IR3, IR5, IR7): HR and Legal in no SOC team, one case role each."""

CID_CLEARED_INVESTIGATOR = {"esutter": (["analyst_l2"], ["insider-risk"])}
"""AN-047 (ADR 0029 IR3): the cid-cleared investigator, in the owning team only."""

EXPECTED_USERS = (
    VIBESOAR_USERS
    | KNOTS_USERS
    | RBAC_OWNER_TEAM
    | PLAYWRIGHT_OPERATORS
    | DPO_TEAMS
    | HR_AND_LEGAL
    | CID_CLEARED_INVESTIGATOR
)


DEFAULT_ROLES = {"rkeller": "analyst_l2", "msteiner": "approver"}
"""``knots_default_role`` (LV-040 R1); everyone else starts with their least privileged role.
msteiner's ``approver`` needs step-up, so since AN-045 it never opens at sign-in."""

NO_ROLE_AT_SIGN_IN = {
    "msteiner",
    "rhuber",
    "auditor1",
    "admin1",
    "admin2",
    "kzimmermann",
    "sbrunner",
    "nmarti",
    "abrunold",
    "lschmit",
    "pwagner",
    "hbaer",
    "ylang",
    "mkessler",
}
"""AN-045: the realm's people whose eligible roles all need step-up."""


@pytest.fixture(scope="module")
def realm() -> dict[str, JsonValue]:
    data = json.loads(REALM_FILE.read_text())
    assert isinstance(data, dict)
    return data


def _list(value: JsonValue) -> list[dict[str, JsonValue]]:
    assert isinstance(value, list)
    return [item for item in value if isinstance(item, dict)]


def test_realm_basics(realm: dict[str, JsonValue]) -> None:
    """The login theme is KNOTS's (KN-010); ``hr_case_officer`` and ``legal_counsel`` come
    with AN-026 (ADR 0029 IR3)."""
    assert realm["realm"] == "vibesoar"
    assert "LOCAL DEV ONLY" in str(realm["displayName"])
    assert realm["loginTheme"] == "knots"
    assert realm["ssoSessionIdleTimeout"] == 900
    assert realm["ssoSessionMaxLifespan"] == 28800
    assert realm["bruteForceProtected"] is True
    assert realm["registrationAllowed"] is False
    roles = realm["roles"]
    assert isinstance(roles, dict)
    names = {r["name"] for r in _list(roles["realm"])}
    assert names == {
        "analyst_l1",
        "analyst_l2",
        "incident_responder",
        "approver",
        "auditor",
        "platform_admin",
        "employee",
        "soc_lead",
        "hr_case_officer",
        "legal_counsel",
    }


def test_demo_users_have_roles_groups_and_totp(realm: dict[str, JsonValue]) -> None:
    users = {str(u["username"]): u for u in _list(realm["users"])}

    assert set(users) == set(EXPECTED_USERS)
    for name, (roles, groups) in EXPECTED_USERS.items():
        user = users[name]
        assert user["realmRoles"] == roles
        assert user["groups"] == [f"/{g}" for g in groups]
        assert str(user["email"]).endswith(".example")
        credentials = {str(c["type"]): c for c in _list(user["credentials"])}
        assert set(credentials) == {"password", "otp"}
        for credential in credentials.values():
            assert "LOCAL DEV ONLY" in str(credential["userLabel"])
        assert str(credentials["password"]["value"]).startswith("local-dev-only-")
        assert "local-dev-only" in str(credentials["otp"]["secretData"])


def test_browser_flow_requires_password_and_totp(realm: dict[str, JsonValue]) -> None:
    """The OTP requirement is a Keycloak import placeholder: REQUIRED unless
    `make dev-mfa-off` sets VIBESOAR_KC_OTP_REQUIREMENT for a developer laptop. The OTP
    form's reference value becomes ``amr=otp`` in the ID token, and new users must enrol."""
    flows = {str(f["alias"]): f for f in _list(realm["authenticationFlows"])}
    assert realm["browserFlow"] == "vibesoar-browser"
    forms = {
        str(e["authenticator"]): e
        for e in _list(flows["vibesoar-browser-forms"]["authenticationExecutions"])
    }

    assert forms["auth-username-password-form"]["requirement"] == "REQUIRED"
    assert forms["auth-otp-form"]["requirement"] == "${VIBESOAR_KC_OTP_REQUIREMENT:REQUIRED}"
    configs = {str(c["alias"]): c["config"] for c in _list(realm["authenticatorConfig"])}
    otp_config = configs[str(forms["auth-otp-form"]["authenticatorConfig"])]
    assert isinstance(otp_config, dict)
    assert otp_config["default.reference.value"] == "otp"
    actions = {str(a["alias"]): a for a in _list(realm["requiredActions"])}
    assert actions["CONFIGURE_TOTP"]["defaultAction"] is True


def test_client_is_public_with_pkce_and_mappers(realm: dict[str, JsonValue]) -> None:
    (client,) = _list(realm["clients"])
    attributes = client["attributes"]
    assert isinstance(attributes, dict)

    assert client["clientId"] == "vibesoar"
    assert client["publicClient"] is True
    assert attributes["pkce.code.challenge.method"] == "S256"
    assert client["directAccessGrantsEnabled"] is False
    assert client["implicitFlowEnabled"] is False
    assert client["redirectUris"] == ["http://127.0.0.1:8000/api/v1/auth/callback"]
    mappers = {str(m["protocolMapper"]) for m in _list(client["protocolMappers"])}
    assert {
        "oidc-amr-mapper",
        "oidc-usermodel-realm-role-mapper",
        "oidc-group-membership-mapper",
    } <= mappers


def test_default_role_attribute_and_mapper(realm: dict[str, JsonValue]) -> None:
    users = {str(u["username"]): u for u in _list(realm["users"])}
    for name, user in users.items():
        attributes = user["attributes"]
        assert isinstance(attributes, dict)
        expected = DEFAULT_ROLES.get(name)
        assert attributes.get("knots_default_role") == ([expected] if expected else None), name
        if expected is not None:
            assert expected in EXPECTED_USERS[name][0]
    (client,) = _list(realm["clients"])
    mappers = {str(m["name"]): m for m in _list(client["protocolMappers"])}
    config = mappers["knots default role"]["config"]
    assert isinstance(config, dict)
    assert config["user.attribute"] == config["claim.name"] == "knots_default_role"
    assert config["id.token.claim"] == "true"


def test_demo_eligibility_needs_four_windows(realm: dict[str, JsonValue]) -> None:
    """R8: rkeller (SOC), msteiner (approver/auditor), pfrei (lead) and one admin cover
    every working role of the demo, so a demo needs four windows instead of eight."""
    users = {str(u["username"]): u for u in _list(realm["users"])}
    covered: set[str] = set()
    for name in ("rkeller", "msteiner", "pfrei", "admin1"):
        roles = users[name]["realmRoles"]
        assert isinstance(roles, list)
        covered.update(str(r) for r in roles)
    assert covered >= {
        "analyst_l1",
        "analyst_l2",
        "incident_responder",
        "approver",
        "auditor",
        "soc_lead",
        "platform_admin",
    }


@pytest.mark.parametrize("version", ["shipped", "analyst"])
def test_the_step_up_only_people_sign_in_with_no_role(
    realm: dict[str, JsonValue], version: str
) -> None:
    """AN-045: under the shipped and the analyst rbac version, exactly these people get no
    default role, the attribute included; everyone else keeps theirs."""
    policy = BASELINE if version == "shipped" else _next_policy()
    with use_policy(policy):
        for name, user in {str(u["username"]): u for u in _list(realm["users"])}.items():
            roles = user["realmRoles"]
            assert isinstance(roles, list)
            eligible = frozenset(r for r in Role if r.value in {str(x) for x in roles})
            attributes = user["attributes"]
            assert isinstance(attributes, dict)
            preferred = attributes.get("knots_default_role")
            chosen = default_role(
                eligible, str(preferred[0]) if isinstance(preferred, list) else None
            )
            if name in NO_ROLE_AT_SIGN_IN:
                assert chosen is None, name
            else:
                assert chosen is not None, name
                assert not requires_step_up(chosen), name


def _next_policy() -> PolicySet:
    root = Path(__file__).resolve().parents[4] / "config" / "rbac" / "next"
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(root.glob("*.yaml"))}).policy
