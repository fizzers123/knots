"""``VIBESOAR_CONFIG_*``: the deployment settings of the configuration life cycle.

The content lives in the flows repository (C10): ``VIBESOAR_FLOWS_REPOSITORY``, its branch
and its author mapping (``VIBESOAR_FLOWS_AUTHOR_DOMAINS``) apply unchanged, folder
``config/<domain>/``. Who approves as owner (``VIBESOAR_CONFIG_OWNER_GROUP``) and how long
the shadow evaluation must run (C6) are deployment settings, never content (G17).
"""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends
from knots.repository import LocalGitRepository
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_contracts.config import (
    DEFAULT_OWNER_GROUP,
    DEFAULT_SHADOW_MIN_DECISIONS,
    DEFAULT_SHADOW_MIN_HOURS,
    ConfigDomainId,
)
from vibesoar_contracts.enums import Role
from vibesoar_contracts.ids import SLUG_PATTERN

DETECTION_OWNER_GROUP = "soc-leads"
"""The demo's SOC leads (K. Zimmermann, P. Frei), the user's decision Q1 of ADR 0025."""
RESPONSE_OWNER_GROUP = "soc-leads"
"""The SOC leads own the playbook values too (FT-031, ADR 0025 Q1 and S6)."""
INSIDER_OWNER_GROUP = "dpo-ch"
"""The DPO team owns the guardrails of insider risk cases (AN-021, ADR 0029 Q4, decided by
the user): independent of the team that investigates (``insider-risk``) and of the CISO
office that directs it."""

CONTENT_FOLDER = "config"
"""``config/<domain>/`` in the content repository (ADR 0017, C10)."""


class ConfigApiSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONFIG_", env_file=".env", extra="ignore", frozen=True
    )

    owner_group: str = Field(default=DEFAULT_OWNER_GROUP, pattern=SLUG_PATTERN)
    """The owner team of RBAC changes (C1): an ``approver`` in it approves every gain."""
    detection_owner_group: str = Field(default=DETECTION_OWNER_GROUP, pattern=SLUG_PATTERN)
    """The owner team of the ``detection`` domain (FT-030, ADR 0025 Q1): a ``soc_lead`` in it
    approves every version that lets more be hidden (``VIBESOAR_CONFIG_DETECTION_OWNER_GROUP``)."""
    response_owner_group: str = Field(default=RESPONSE_OWNER_GROUP, pattern=SLUG_PATTERN)
    """The owner team of the ``response`` domain (FT-031, ADR 0025 S6): a ``soc_lead`` in it
    approves every wider version of the playbook values
    (``VIBESOAR_CONFIG_RESPONSE_OWNER_GROUP``)."""
    insider_owner_group: str = Field(default=INSIDER_OWNER_GROUP, pattern=SLUG_PATTERN)
    """The owner team of the ``insider`` domain (AN-021, ADR 0029 Q4): an ``approver`` in it
    approves every wider version of the insider case guardrails
    (``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP``). Its members' ``approver`` is bound to their
    group in ``rbac`` (ADR 0028 PD7); an owner approval is not an approval step, so that
    guard does not apply to it (ADR 0029 IR8)."""
    shadow_min_hours: int = Field(default=DEFAULT_SHADOW_MIN_HOURS, ge=1, le=24 * 30)
    shadow_min_decisions: int = Field(default=DEFAULT_SHADOW_MIN_DECISIONS, ge=1)
    """C6: at least 24 h **and** 1000 decisions; a deployment may ask for more, not less
    than one of each."""
    sync_per_minute: int = Field(default=6, ge=1, le=60)
    mutations_per_minute: int = Field(default=30, ge=1, le=120)
    test_runs_per_minute: int = Field(default=6, ge=1, le=60)
    baseline_on_start: bool = False
    """Activate the shipped baseline as ``rbac`` version 1 on the first start without any
    activation (ADR 0017 section 4, step 4). Idempotent. Off by default, so a test that
    starts the app never writes it into the database a ``.env`` names; the compose stacks
    turn it on (``VIBESOAR_CONFIG_BASELINE_ON_START``)."""


@dataclass(frozen=True)
class OwnerTeam:
    """Who approves a wider version of one domain: a member of ``group`` with ``role``."""

    group: str
    role: Role


def owner_for(settings: ConfigApiSettings, domain: ConfigDomainId) -> OwnerTeam:
    """The owner team of ``domain``: a deployment setting, never content (G17). The SOC
    leads own ``detection`` and ``response`` (ADR 0025 Q1, S6); the DPO team ``insider``
    (``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP``, approving role ``approver``; ADR 0029 Q4);
    every other domain the configuration's owner team (``VIBESOAR_CONFIG_OWNER_GROUP``,
    approving role ``approver``)."""
    if domain is ConfigDomainId.INSIDER:
        return OwnerTeam(settings.insider_owner_group, Role.APPROVER)
    if domain is ConfigDomainId.DETECTION:
        return OwnerTeam(settings.detection_owner_group, Role.SOC_LEAD)
    if domain is ConfigDomainId.RESPONSE:
        return OwnerTeam(settings.response_owner_group, Role.SOC_LEAD)
    return OwnerTeam(settings.owner_group, Role.APPROVER)


def get_config_settings() -> ConfigApiSettings:
    """FastAPI dependency; tests override it."""
    return ConfigApiSettings()


def open_content(flows: FlowApiSettings) -> LocalGitRepository:
    """The content repository of flows, read with the ``ContentRepository`` methods."""
    return LocalGitRepository(flows.repository, branch=flows.branch, subdir=flows.folder)


def get_content_repository(
    flows: Annotated[FlowApiSettings, Depends(get_flow_settings)],
) -> LocalGitRepository:
    return open_content(flows)
