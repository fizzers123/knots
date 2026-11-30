"""Draft workspaces of the notebook editor (NB-074, ADR 0022 E3) and the editor's access
check (NB-073): open, list, submit and discard a draft, a git worktree of
``capabilities/<capability>/`` on ``draft/<user>/<capability>-<date>``. See ``README.md``."""

from vibesoar_api.notebook_drafts.routes import install as setup
from vibesoar_api.notebook_drafts.routes import router

__all__ = ["router", "setup"]
