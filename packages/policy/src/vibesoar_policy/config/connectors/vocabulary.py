"""What code fixes for the ``connectors`` domain: no document changes these.

- **Deployment endpoints** (``DEPLOYMENT_ENDPOINTS``): an instance may name where it runs
  as a deployment setting instead of a URL. The only one is ``mock-world``, the demo's
  simulated products (``VIBESOAR_MOCK_WORLD_URL``): demo infrastructure whose address
  each installation sets (``http://mock-world:8010`` in compose, ``127.0.0.1`` locally),
  so version 1 is today's instance on every installation, byte for byte. A bank's real
  product is a literal ``https`` URL in the document, and a new one needs the owner
  approval (the impact report marks it ``wider``).
- **The grammar of a secret reference** (``REFERENCE``): two to eight lowercase words
  joined by ``/`` (``defender-endpoint/api-token``), the intersection of what every
  provider of ``VIBESOAR_SECRETS_PROVIDER`` names: the development file, Vault KV v2
  (``<path>/<key>``) and Azure Key Vault (``<a>--<b>``, letters, digits and dashes only).
- **What looks like a value** (:func:`looks_like_a_value`): long or mixed letter-digit
  words, JWTs, PEM blocks, ``key=value`` pairs and the prefixes of common tokens. A
  document holds references and plain identifiers only; anything that looks like a
  credential is refused (CON1), whether or not it is one.
- **The steps a document names**: ``detect``, ``investigate`` and ``act``. ``track`` is
  always KNOTS (``CLAUDE.md`` section 1) and is not configurable.
- **The code connectors**: ``cyberark``, ``entra-pim`` and ``portal`` (K3, CG19) never
  have an instance (``CODE_CONNECTORS`` of the contracts).
- **A combined step provider** (FT-022): ``builtin+<connector>``, both sources side by
  side, only where a consumer shows two sources without blending them
  (``COMBINABLE_STEPS``: UEBA's ``detect``, KNOTS Simple UEBA's score next to an external
  product's alert risk). Anywhere else it is refused (``step_provider_not_combinable``).
"""

import re
from typing import Final

from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import Capability, Step

DOMAIN: Final = "connectors"
SCHEMA_VERSION: Final = 1
DOCUMENTS: Final = ("instances", "providers")

MOCK_WORLD: Final = "mock-world"
DEPLOYMENT_ENDPOINTS: Final = frozenset({MOCK_WORLD})
"""Endpoints the deployment names (``VIBESOAR_MOCK_WORLD_URL``), never the document."""
BUILTIN: Final = "builtin"
"""The step provider that is KNOTS itself."""
COMBINED: Final = "+"
"""``builtin+<connector>``: KNOTS and the product, side by side (FT-022)."""
PROVIDER_PATTERN: Final = r"^(builtin|[a-z][a-z0-9_-]{1,63}|builtin\+[a-z][a-z0-9_-]{1,63})$"
"""A step provider: ``builtin``, a connector id (``ProviderId``) or ``builtin+<connector>``."""
COMBINABLE_STEPS: Final = frozenset({(Capability.UEBA, Step.DETECT)})
"""Where a combined provider is allowed: the consumer shows each source on its own."""

PROD_TENANT: Final = "prod"
TENANT_PATTERN: Final = r"^[a-z0-9][a-z0-9-]{0,62}$"
"""As the mock world's ``wire.TENANT_PATTERN``: what the definitions send as the tenant."""
SLOT_PATTERN: Final = r"^[a-z][a-z0-9-]{0,63}$"
"""A definition's ``auth.slot``, for example ``api-token``."""
ATTRIBUTE_PATTERN: Final = r"^[A-Za-z][A-Za-z0-9_]{0,63}$"
"""As ``ConnectorInstance.attributes`` names (``vibesoar_connector_sdk.broker.instance``)."""
CLIENT_ID_PATTERN: Final = r"^[A-Za-z0-9._:@/-]{1,200}$"
SCOPE_PATTERN: Final = r"^[\x21-\x7e ]{1,500}$"

_WORD: Final = r"[a-z0-9]+(?:-[a-z0-9]+)*"
REFERENCE: Final = re.compile(rf"^{_WORD}(?:/{_WORD}){{1,7}}$")
MAX_REFERENCE_LENGTH: Final = 200
URL: Final = re.compile(
    r"^https://(?P<host>[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)"
    r"(?::(?P<port>[0-9]{1,5}))?(?P<path>(?:/[A-Za-z0-9._-]+)*)/?$"
)
"""A literal base or token URL: ``https``, a lowercase host name, an optional port and a
plain path. No credentials, query, fragment, percent escape or ``..`` (CON2)."""
TOKEN_PATH: Final = re.compile(r"^(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*){1,16}$")
"""A token route below the instance's own endpoint (``/databricks/oidc/v1/token``)."""

MAX_INSTANCES: Final = 64
MAX_SLOTS: Final = 10
MAX_ATTRIBUTES: Final = 19
"""``ConnectorInstance`` holds at most 20 attributes, one of them the tenant."""

RESERVED_ATTRIBUTES: Final = frozenset({"tenant"})

KNOTS_NAMESPACES: Final = frozenset({"audit", "mock-world", "scenario-db"})
"""Secrets of KNOTS itself (the audit checkpoint key, the mock world's admin and scenario
tokens, the scenario database): never a connector's reference (FT-090)."""


def foreign_reference(connector_id: str, reference: str, others: frozenset[str]) -> bool:
    """Whether a reference of ``connector_id``'s instance could name a secret that is not
    its own: it must name the connector as one of its segments (``fortigate/api-token``,
    or a bank's layout such as ``knots/prod/fortigate/api-token``), and no segment may be
    another instance (``others``), a code connector (``cyberark``, ``entra-pim``,
    ``portal``, CON3) or a KNOTS namespace (:data:`KNOTS_NAMESPACES`)."""
    segments = reference.split("/")
    if connector_id not in segments:
        return True
    return any(
        s != connector_id and (s in others or s in CODE_CONNECTORS or s in KNOTS_NAMESPACES)
        for s in segments
    )


_CREDENTIAL_WORDS: Final = (
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "credential",
    "privatekey",
    "private_key",
)
"""An attribute named like one of these would hold a credential: never an attribute."""
_MARKERS: Final = re.compile(
    r"(?i)(-----begin|bearer\s|basic\s|\beyj[a-z0-9_-]{6,}|\b(?:ghp|gho|ghs|glpat|xox[abprs])[-_]"
    r"|\bsk-[a-z0-9]{8,}|\bakia[a-z0-9]{12,}|[a-z_]*(?:password|secret|token|key)\s*[=:])"
)
_RUN: Final = re.compile(r"[A-Za-z0-9+=]+")
LONG_WORD: Final = 24
MIXED_WORD: Final = 16


def looks_like_a_value(text: str) -> bool:
    """Whether ``text`` might be a credential rather than a name: a known marker (a PEM
    block, ``Bearer``, a JWT, a token prefix, ``key=``), a word of 24 characters or more,
    or a word of 16 or more that mixes letters and digits. Plain names (``api-token``,
    ``defender-endpoint``, a UUID) never match."""
    if _MARKERS.search(text):
        return True
    for word in _RUN.findall(text):
        if len(word) >= LONG_WORD or "+" in word or word.endswith("="):
            return True
        if (
            len(word) >= MIXED_WORD
            and any(c.isdigit() for c in word)
            and any(c.isalpha() for c in word)
        ):
            return True
    return False


def credential_name(name: str) -> bool:
    """An attribute name that announces a credential (``apiKey``, ``client_secret``)."""
    folded = name.lower()
    return any(word in folded for word in _CREDENTIAL_WORDS)


def provider_connectors(provider: str) -> tuple[str, ...]:
    """The connectors a step provider names: none for ``builtin``, else one (the part
    after ``builtin+`` of a combined provider)."""
    if provider == BUILTIN:
        return ()
    prefix = BUILTIN + COMBINED
    return (provider.removeprefix(prefix),)


def is_combined(provider: str) -> bool:
    return COMBINED in provider


def is_code_connector(connector_id: str) -> bool:
    return connector_id in CODE_CONNECTORS
