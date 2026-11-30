"""What code fixes for the ``response`` domain: no document changes these.

- **One document per playbook**, named by the playbook's id
  (``config/response/credential-stealer-response.yaml``). The content layer of every
  domain reads the documents directly in ``config/<domain>/`` and the suite in
  ``tests/``, so the values are not in a ``playbooks/`` subfolder (ADR 0025 S6 sketches
  one): the layout keeps the pipeline unchanged.
- **The values** are strings (one line, at most 200 characters, never a placeholder),
  integers, booleans and lists of those: the types of the playbook schema subset.
- **The names with a meaning in code** (``vibesoar_contracts.playbooks.configuration``):
  ``<name>Limit`` (a positive integer), ``approvalFromRisk`` (a risk class) and
  ``excludedServiceTiers`` (service tiers, each once).
"""

from typing import Final

from vibesoar_contracts.playbooks import APPROVAL_FROM_RISK, EXCLUDED_SERVICE_TIERS, LIMIT_SUFFIX

DOMAIN: Final = "response"
SCHEMA_VERSION: Final = 1
DOCUMENT_PATTERN: Final = r"^[a-z][a-z0-9_-]{1,63}$"
"""A document is a playbook id (``Slug``)."""
MAX_PLAYBOOKS: Final = 200
MAX_VALUES: Final = 50
MAX_ITEMS: Final = 100
MAX_TEXT: Final = 200
DAYS_SUFFIX: Final = "Days"
"""``iocExpirationDays``: more days is wider (an indicator blocked for longer)."""

__all__ = [
    "APPROVAL_FROM_RISK",
    "DAYS_SUFFIX",
    "DOCUMENT_PATTERN",
    "DOMAIN",
    "EXCLUDED_SERVICE_TIERS",
    "LIMIT_SUFFIX",
    "MAX_ITEMS",
    "MAX_PLAYBOOKS",
    "MAX_TEXT",
    "MAX_VALUES",
    "SCHEMA_VERSION",
]
