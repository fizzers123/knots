"""FT-031 (ADR 0025 Q1 and S6): the owner of the ``response`` domain is a deployment setting,
never content. A ``soc_lead`` of ``soc-leads`` approves a wider version of the playbook
values, through the same owner seam as ``detection`` (``owner_for``, ``owner_approver``).
Pure: no database."""

import pytest

from vibesoar_api.config import rules
from vibesoar_api.config.settings import ConfigApiSettings, owner_for
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import Role


def _who(role: Role, *groups: str) -> Principal:
    return Principal(
        user_id="kzimmermann",
        display_name="K. Zimmermann",
        roles=frozenset({role}),
        group_ids=frozenset(groups),
    )


def test_the_soc_leads_own_response() -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, ConfigDomainId.RESPONSE)
    assert (owner.group, owner.role) == ("soc-leads", Role.SOC_LEAD)


def test_only_a_soc_lead_of_the_team_approves_for_response() -> None:
    owner = owner_for(ConfigApiSettings(), ConfigDomainId.RESPONSE)
    assert rules.owner_approver(_who(Role.SOC_LEAD, "soc-leads"), owner.group, owner.role)
    role_outside_the_team = _who(Role.SOC_LEAD, "soc-l2")
    team_without_the_role = _who(Role.APPROVER, "soc-leads")
    for refused in (
        role_outside_the_team,
        team_without_the_role,
        _who(Role.PLATFORM_ADMIN, "soc-leads"),
    ):
        assert not rules.owner_approver(refused, owner.group, owner.role)


def test_rbac_keeps_the_approver_of_its_owner_team() -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, ConfigDomainId.RBAC)
    assert (owner.group, owner.role) == (settings.owner_group, Role.APPROVER)
    assert rules.owner_approver(_who(Role.APPROVER, owner.group), owner.group, owner.role)
    assert not rules.owner_approver(_who(Role.SOC_LEAD, owner.group), owner.group, owner.role)


def test_the_response_owner_is_a_deployment_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    """The detection owner is its own setting: moving one team never moves the other."""
    monkeypatch.setenv("VIBESOAR_CONFIG_RESPONSE_OWNER_GROUP", "soc-zurich-leads")
    owner = owner_for(ConfigApiSettings(), ConfigDomainId.RESPONSE)
    assert owner.group == "soc-zurich-leads"
    assert owner.role is Role.SOC_LEAD
    assert owner_for(ConfigApiSettings(), ConfigDomainId.DETECTION).group == "soc-leads"
