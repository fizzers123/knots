"""Evidence and point in time of configuration versions (CF-024, ADR 0017): the evidence
bundle of a version as JSON and as a printable page, and the version in force at a time
with "could person X do Y on item Z then". See ``README.md``."""

from vibesoar_api.config_evidence.routes import router

__all__ = ["router"]
