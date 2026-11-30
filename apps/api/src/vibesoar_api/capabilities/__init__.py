"""Platform > Capabilities (NB-017, ADR 0021 section 8): the list of capabilities, one page
per capability (data contract with freshness, the Bronze, Silver and Gold pipeline, Decide
and Act), a source's connection for platform admins, and the legacy mapping of flow and
connector ids to notebooks. Read only. See ``README.md``."""

from vibesoar_api.capabilities.routes import install as setup
from vibesoar_api.capabilities.routes import router

__all__ = ["router", "setup"]
