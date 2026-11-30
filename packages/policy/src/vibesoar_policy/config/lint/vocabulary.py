"""What code fixes for the ``lint`` domain (AN-074): no document changes these."""

from typing import Final

DOMAIN: Final = "lint"
SCHEMA_VERSION: Final = 1
DOCUMENT: Final = "rules"
DOCUMENTS: Final = (DOCUMENT,)
EVERY_CHANGE: Final = (
    "a lint rule decides which content may be promoted: a new blocking rule can hold back "
    "a fix the SOC needs, and a removed or lowered one lets through what the bank forbade, "
    "so the owner approves every change"
)
"""Why the owner (``VIBESOAR_CONFIG_OWNER_GROUP``, the CISO office) approves every change
of a ``lint`` version, a narrowing too (``owner_approves_every_change``)."""
NO_SHADOW_WINDOW: Final = (
    "a lint version decides no access and no signal, so there is no window of decisions: "
    "its shadow report is part of the impact report, where the candidate's rules run over "
    "every content item in PROD and the report counts, per item, the findings they add or "
    "remove; the promoter and the owner confirm that report's hash before the promotion"
)
"""Why the gate's ``shadow`` check is waived for ``lint`` (``ConfigDomainSpec.shadow``)."""
MAX_SHADOW_ITEMS: Final = 5000
"""The shadow report reads at most this many content items; more is refused (fail
closed), never cut short."""
