"""``VIBESOAR_CONNECTOR_CONTENT_*``: the deployment settings of the connector life cycle.

The definitions live in the flows repository (K8): ``VIBESOAR_FLOWS_REPOSITORY``, its
branch and its author mapping (``VIBESOAR_FLOWS_AUTHOR_DOMAINS``) apply unchanged, folder
``connectors/<id>/``. The owner team of action changes is the configuration's
(``VIBESOAR_CONFIG_OWNER_GROUP``, K5). The shipped baseline is the folder the loaders read
(``VIBESOAR_CONNECTOR_BASELINE_DIR``, CN-014). None of these is content (CG17).
"""

from pathlib import Path
from typing import Annotated

from fastapi import Depends
from knots.repository import LocalGitRepository
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.config.settings import ConfigApiSettings
from vibesoar_api.connector_runtime.loader import RuntimeSettings
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_contracts.connector_content import DEFAULT_SHADOW_MIN_POLLS
from vibesoar_contracts.ids import SLUG_PATTERN

CONTENT_FOLDER = "connectors"
"""``connectors/<id>/`` in the content repository (ADR 0018 section 2, K8)."""


def _config_owner_group() -> str:
    """``VIBESOAR_CONFIG_OWNER_GROUP``: the configuration's owner team is the connectors'."""
    return ConfigApiSettings().owner_group


def _baseline_dir() -> Path:
    """``VIBESOAR_CONNECTOR_BASELINE_DIR``, the folder the loaders read (CN-014)."""
    return RuntimeSettings().connector_baseline_dir


class ConnectorContentSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_CONTENT_", env_file=".env", extra="ignore", frozen=True
    )

    owner_group: str = Field(default_factory=_config_owner_group, pattern=SLUG_PATTERN)
    """The owner team (K5): an ``approver`` in it approves every action change."""
    shadow_min_polls: int = Field(default=DEFAULT_SHADOW_MIN_POLLS, ge=DEFAULT_SHADOW_MIN_POLLS)
    """K7: at least 3 reviewed read shadow polls; a deployment may ask for more."""
    baseline_dir: Path = Field(default_factory=_baseline_dir)
    """The shipped baseline definitions (``connectors/`` of the release, CN-013)."""
    playbook_dir: Path | None = None
    """The PROD playbooks for the dependency check (CG20); default: the library the
    installed worker ships (``vibesoar_worker/playbooks/library``)."""
    sync_per_minute: int = Field(default=6, ge=1, le=60)
    mutations_per_minute: int = Field(default=30, ge=1, le=120)
    test_runs_per_minute: int = Field(default=6, ge=1, le=60)
    stops_per_minute: int = Field(default=10, ge=1, le=60)
    baseline_on_start: bool = False
    """Activate the shipped baseline as version 1 of every definition on the first start
    without an activation (ADR 0018 section 9, step 5). Idempotent. Off by default, so a
    test that starts the app never writes it into the database a ``.env`` names; a stack
    turns it on (``VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START``)."""


def get_connector_settings() -> ConnectorContentSettings:
    """FastAPI dependency; tests override it."""
    return ConnectorContentSettings()


def open_content(flows: FlowApiSettings) -> LocalGitRepository:
    """The content repository of flows, read with the ``ContentRepository`` methods."""
    return LocalGitRepository(flows.repository, branch=flows.branch, subdir=flows.folder)


def get_content_repository(
    flows: Annotated[FlowApiSettings, Depends(get_flow_settings)],
) -> LocalGitRepository:
    return open_content(flows)
