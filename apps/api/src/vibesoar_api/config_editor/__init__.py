"""The matrix editor's proposals (CF-031, ADR 0017 C2): documents written in the UI's
forms, validated, committed as the signed-in platform admin and synced, behind the
deployment switch ``VIBESOAR_CONFIG_UI_EDITOR`` (off by default). See ``README.md``."""

from vibesoar_api.config_editor.routes import install as setup
from vibesoar_api.config_editor.routes import router

__all__ = ["router", "setup"]
