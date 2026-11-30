"""FT-030 (ADR 0025 Q1): the owner team per domain is a deployment setting, never content.

The SOC leads (``soc-leads``, role ``soc_lead``) own ``detection``; every other domain keeps
the configuration's owner team (``VIBESOAR_CONFIG_OWNER_GROUP``, role ``approver``)."""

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


def test_the_soc_leads_own_detection() -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, ConfigDomainId.DETECTION)
    assert (owner.group, owner.role) == ("soc-leads", Role.SOC_LEAD)
    assert rules.owner_approver(_who(Role.SOC_LEAD, "soc-leads"), owner.group, owner.role)
    assert not rules.owner_approver(_who(Role.APPROVER, "soc-leads"), owner.group, owner.role)
    assert not rules.owner_approver(_who(Role.SOC_LEAD, "soc-l2"), owner.group, owner.role)


SOC_LEAD_DOMAINS = frozenset({ConfigDomainId.DETECTION, ConfigDomainId.RESPONSE})
"""FT-031: the SOC leads own ``response`` too (``test_response_owner.py``)."""
OWN_OWNER_DOMAINS = SOC_LEAD_DOMAINS | {ConfigDomainId.INSIDER}
"""AN-021: the DPO team owns ``insider`` (ADR 0029 Q4; ``test_insider_domain.py``)."""


@pytest.mark.parametrize("domain", [d for d in ConfigDomainId if d not in OWN_OWNER_DOMAINS])
def test_every_other_domain_keeps_the_configurations_owner(domain: ConfigDomainId) -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, domain)
    assert (owner.group, owner.role) == (settings.owner_group, Role.APPROVER)


def test_insider_is_the_dpo_teams_and_never_the_configurations_owner() -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, ConfigDomainId.INSIDER)
    assert (owner.group, owner.role) == ("dpo-ch", Role.APPROVER)
    assert owner.group != settings.owner_group


def test_the_detection_owner_is_a_deployment_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_CONFIG_DETECTION_OWNER_GROUP", "ciso-office")
    owner = owner_for(ConfigApiSettings(), ConfigDomainId.DETECTION)
    assert owner.group == "ciso-office"
    assert owner.role is Role.SOC_LEAD
