"""FT-092 (ADR 0025 Q1): who fills the SOC lead step of a suppression, without a database.

The SOC lead step is the ``detection`` owner's: a member of the owner team of FT-030's seam
(``owner_for(settings, DETECTION)``, ``VIBESOAR_CONFIG_DETECTION_OWNER_GROUP``, the demo's
``soc-leads``) who holds its owner role (``gate.DOMAIN_OWNER_ROLES``: ``soc_lead``).
"""

from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions.lifecycle import in_owner_team
from vibesoar_contracts.enums import Classification, Role

DEFAULTS = ConfigApiSettings(_env_file=None)


def person(*roles: Role, groups: frozenset[str]) -> Principal:
    return Principal(
        user_id="someone",
        display_name="Someone",
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=Classification.CONFIDENTIAL,
    )


def test_the_demo_owner_team_is_the_soc_leads() -> None:
    assert DEFAULTS.detection_owner_group == "soc-leads"


def test_a_soc_lead_of_soc_leads_is_in_the_owner_team() -> None:
    """K. Zimmermann: role ``soc_lead``, only team ``soc-leads`` (capability orchestration)."""
    assert in_owner_team(person(Role.SOC_LEAD, groups=frozenset({"soc-leads"})), DEFAULTS)


def test_a_soc_lead_of_another_team_is_not() -> None:
    assert not in_owner_team(person(Role.SOC_LEAD, groups=frozenset({"soc-l2"})), DEFAULTS)


def test_an_l2_analyst_in_soc_leads_is_not_without_the_active_soc_lead_role() -> None:
    """P. Frei before she activates ``soc_lead`` (LV-040): her team alone is not enough."""
    groups = frozenset({"soc-l2", "soc-leads", "insider-risk"})
    assert not in_owner_team(person(Role.ANALYST_L2, groups=groups), DEFAULTS)


def test_the_owner_team_is_a_deployment_setting() -> None:
    other = ConfigApiSettings(_env_file=None, detection_owner_group="detection-owners")
    lead = person(Role.SOC_LEAD, groups=frozenset({"soc-leads"}))
    assert not in_owner_team(lead, other)
    assert in_owner_team(person(Role.SOC_LEAD, groups=frozenset({"detection-owners"})), other)
