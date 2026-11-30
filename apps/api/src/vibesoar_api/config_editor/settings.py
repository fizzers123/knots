"""``VIBESOAR_CONFIG_UI_EDITOR``: the deployment switch of the matrix editor (C2, CF-031).

Off by default. With it off, ``POST /config/{domain}/proposals`` answers 404 and the API
process holds no writer: :func:`vibesoar_api.config_editor.writer.install` never imports
``knots.repository_writer``. ``local`` commits to the flows repository (C10) with git
plumbing; a GitLab repository gets a merge request instead, through
``knots.repository_writer.GitLabMergeRequestWriter`` once a transport exists.

Read here and nowhere else: neither the kernel nor the life cycle know the switch.
"""

from enum import StrEnum

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class EditorMode(StrEnum):
    OFF = "off"
    """No editor: the route answers 404 and no writer exists (the default)."""
    LOCAL = "local"
    """Commit to the local flows repository (``VIBESOAR_FLOWS_REPOSITORY``), as the demo."""


class EditorSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONFIG_", env_file=".env", extra="ignore", frozen=True
    )

    ui_editor: EditorMode = EditorMode.OFF
    """``VIBESOAR_CONFIG_UI_EDITOR``. An unknown value fails the start (fail closed)."""
    proposals_per_minute: int = Field(default=6, ge=1, le=60)
    """``VIBESOAR_CONFIG_PROPOSALS_PER_MINUTE``: proposals a person may make per minute."""
