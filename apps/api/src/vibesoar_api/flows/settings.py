"""``VIBESOAR_FLOWS_*``: where the flow repository is and whose commits count."""

from pathlib import Path

from knots.repository import LocalGitRepository
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_contracts.content_tests import DEFAULT_SHADOW_BATCHES


class FlowApiSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_FLOWS_", env_file=".env", extra="ignore", frozen=True
    )

    repository: Path = Path()
    """The git repository (the local mock of ``FlowRepository``); default: this one."""
    branch: str = Field(default="main", max_length=200)
    folder: str = Field(default="flows", pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    author_domains: frozenset[str] = frozenset({"privatbank.example"})
    """A commit author ``<login>@<domain>`` maps to the KNOTS user ``<login>`` for these
    domains only. The local mock trusts the address git records (ADR 0011)."""
    sync_per_minute: int = Field(default=6, ge=1, le=120)
    shadow_batches: int = Field(default=DEFAULT_SHADOW_BATCHES, ge=1, le=50)
    """Reviewed shadow batches a promotion needs (LIVE L8, ``N``)."""
    test_runs_per_minute: int = Field(default=10, ge=1, le=120)
    """Scenario and shadow runs a person may start per minute."""
    canary_definitions: Path | None = None
    """The canary definitions (LR-3); default: the worker's ``canary/definitions.yaml``."""

    def open(self) -> LocalGitRepository:
        return LocalGitRepository(self.repository, branch=self.branch, subdir=self.folder)


def get_flow_settings() -> FlowApiSettings:
    """FastAPI dependency; tests override it with a temporary repository."""
    return FlowApiSettings()
