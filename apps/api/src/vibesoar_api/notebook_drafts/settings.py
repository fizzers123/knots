"""``VIBESOAR_NOTEBOOK_DRAFTS_*``: where the draft worktrees live and how often a person may
open, submit or discard one.

The worktrees belong to the content repository of flows, connectors and notebooks
(``VIBESOAR_FLOWS_REPOSITORY``, its branch and author domains). Their folder is the volume
the editor mounts as ``/home/knots/drafts`` (NB-073). There is no default: without
``VIBESOAR_NOTEBOOK_DRAFTS_DIR`` the draft routes answer 503 ``drafts_unavailable``, so a
development checkout never gets worktrees by accident.

``..._EDITOR`` (``off`` by default) says whether the editor itself runs (FT-001): the compose
file sets it from ``KNOTS_EDITOR``, the same switch that adds the profile ``editor``
(``docs/homelab.md`` section 7). The API only reports it (``getEditorAccess``), so the edit
page explains an editor that is off instead of framing ``/editor/`` and its 502.

The ``ai-assistant`` switch (NB-075, ADR 0022 E5) lives here too: ``..._AI_ASSISTANT``
(``off`` by default), ``..._AI_EGRESS`` (the install has the egress entry of
``infra/editor/egress/``) and ``..._AI_ORGANISATION_RESTRICTED`` (the editor's managed
settings carry ``forceLoginOrgUUID``). See ``assistant.py``.
"""

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class NotebookDraftSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_NOTEBOOK_DRAFTS_", env_file=".env", extra="ignore", frozen=True
    )

    dir: Path | None = None
    """The drafts folder (the editor's ``editor-drafts`` volume); a draft's worktree is
    ``<dir>/<user>/<capability>-<date>``. Must be outside the content repository."""
    mutations_per_minute: int = Field(default=20, ge=1, le=120)
    """Opens, submits and discards per person and minute."""
    editor: Literal["off", "on"] = "off"
    """The notebook editor runs on this installation (``KNOTS_EDITOR``). Off by default,
    as the compose profile ``editor``."""
    ai_assistant: Literal["off", "on"] = "off"
    """The connector ``ai-assistant``: Claude Code in the editor. Off by default (NFR-02)."""
    ai_egress: bool = False
    """The install has the editor's egress entry for Anthropic's endpoints only. Without
    it (air-gapped), a switched-on assistant is still off: ``no_egress``."""
    ai_organisation_restricted: bool = False
    """The editor's managed settings restrict sign-in to the bank's Claude organisation
    (``forceLoginOrgUUID``); shown, never the organisation's id."""


def get_draft_settings() -> NotebookDraftSettings:
    """FastAPI dependency; tests override it with a temporary folder."""
    return NotebookDraftSettings()
