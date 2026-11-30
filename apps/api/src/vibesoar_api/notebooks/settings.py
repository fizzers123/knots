"""``VIBESOAR_NOTEBOOKS_*``: the deployment settings of the notebook life cycle.

The notebooks live in the content repository of flows and connectors (K8): the repository,
its branch and its author mapping are ``VIBESOAR_FLOWS_*`` (``FlowApiSettings``), the owner
team, the read shadow minimum and the PROD playbooks are ``VIBESOAR_CONNECTOR_CONTENT_*``
(``ConnectorContentSettings``). This file adds only what is the notebooks' own: the
shipped baseline folder, the rate limits and what the kernel page shows. None of it is
content (CG17).
"""

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    DEFAULT_IDLE_MINUTES,
    DEFAULT_QUEUE,
    DEFAULT_RESTART_HOURS,
    DEFAULT_SHADOW_REQUIRED,
)

MiB = 1024 * 1024


def _shipped() -> Path:
    """``capabilities/`` of the release: the repository root as the image lays it out."""
    return Path(__file__).resolve().parents[5] / CAPABILITIES_FOLDER


class NotebookSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_NOTEBOOKS_", env_file=".env", extra="ignore", frozen=True
    )

    baseline_dir: Path = Field(default_factory=_shipped)
    """The shipped notebooks (``capabilities/`` of the release, NB-020)."""
    baseline_on_start: bool = False
    """Activate the shipped request notebooks on the first start (as CN-020's baseline).
    Off by default, so a test that starts the app never writes into the database a
    ``.env`` names; a stack turns it on."""
    shadow_required: int = Field(default=DEFAULT_SHADOW_REQUIRED, ge=DEFAULT_SHADOW_REQUIRED)
    """Reviewed calls a requests notebook's request shadow needs (section 5)."""
    sync_per_minute: int = Field(default=6, ge=1, le=60)
    mutations_per_minute: int = Field(default=30, ge=1, le=120)
    stops_per_minute: int = Field(default=10, ge=1, le=60)
    evidence_per_minute: int = Field(default=30, ge=1, le=120)


class KernelSettings(BaseSettings):
    """``VIBESOAR_KERNELS_*``: the kernel host's limits (NB-014), read here only to show them
    on the kernel page. The host enforces them, never the API."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_KERNELS_", env_file=".env", extra="ignore", frozen=True
    )

    memory_mb: int = Field(default=512, ge=64, le=8192)
    idle_minutes: int = Field(default=DEFAULT_IDLE_MINUTES, ge=1, le=1440)
    queue: int = Field(default=DEFAULT_QUEUE, ge=1, le=64)
    restart_hours: int = Field(default=DEFAULT_RESTART_HOURS, ge=1, le=168)
    tick_timeout_seconds: float = Field(default=10.0, gt=0, le=600)
    interval_seconds: int = Field(default=5, ge=1, le=3600)


def get_notebook_settings() -> NotebookSettings:
    """FastAPI dependency; tests override it."""
    return NotebookSettings()


def get_kernel_settings() -> KernelSettings:
    return KernelSettings()
