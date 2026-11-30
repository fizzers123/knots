"""The schema of the ``connectors`` documents, strict and camelCase (as ``config.schema``).

``instances.yaml`` names, per content connector, where it runs and which secret
**reference** each slot of its definition maps to; ``providers.yaml`` names, per
capability, who provides ``detect``, ``investigate`` and ``act``. Unknown keys are refused,
so a document cannot carry a ``password`` or ``token`` key anywhere: a credential has no
field to go in. What a field may hold beyond its shape (a reference that looks like a
value, a URL without TLS) is the guardrails' (CON1 to CON4), so the refusal names a
reason code rather than a pattern.
"""

from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import ConnectorId
from vibesoar_policy.config.connectors.vocabulary import (
    ATTRIBUTE_PATTERN,
    CLIENT_ID_PATTERN,
    MAX_ATTRIBUTES,
    MAX_INSTANCES,
    MAX_REFERENCE_LENGTH,
    MAX_SLOTS,
    PROVIDER_PATTERN,
    SCOPE_PATTERN,
    SLOT_PATTERN,
    TENANT_PATTERN,
)
from vibesoar_policy.config.schema import DocumentModel

_LINE = r"^[^\x00-\x1f\x7f]*$"
Text = Annotated[str, StringConstraints(min_length=1, max_length=500, pattern=_LINE)]
"""One line of text; what it may mean is checked by the guardrails."""
Reference = Annotated[
    str, StringConstraints(min_length=1, max_length=MAX_REFERENCE_LENGTH, pattern=_LINE)
]
SlotName = Annotated[str, StringConstraints(pattern=SLOT_PATTERN)]
AttributeName = Annotated[str, StringConstraints(pattern=ATTRIBUTE_PATTERN)]
AttributeValue = Annotated[str, StringConstraints(max_length=256, pattern=_LINE)]
Tenant = Annotated[str, StringConstraints(pattern=TENANT_PATTERN)]
ClientId = Annotated[str, StringConstraints(pattern=CLIENT_ID_PATTERN)]
OAuthScope = Annotated[str, StringConstraints(pattern=SCOPE_PATTERN)]
StepProviderId = Annotated[str, StringConstraints(pattern=PROVIDER_PATTERN)]
"""``builtin``, a connector id, or ``builtin+<connector>`` (FT-022; where a combination is
allowed is CON4's)."""


class EndpointDocument(DocumentModel):
    """Where the product answers: a deployment endpoint (``mock-world``) or a URL."""

    deployment: Literal["mock-world"] | None = None
    url: Text | None = None

    @model_validator(mode="after")
    def _one(self) -> Self:
        if (self.deployment is None) == (self.url is None):
            msg = "an endpoint is a deployment endpoint or a URL"
            raise ValueError(msg)
        return self


class OAuthDocument(DocumentModel):
    """OAuth 2.0 client credentials: the client secret is the definition's slot (a
    reference); the token route is below the endpoint (``tokenPath``) or a URL."""

    token_path: Text | None = None
    token_url: Text | None = None
    client_id: ClientId
    scope: OAuthScope | None = None
    grant_encoding: Literal["form", "json"] = "form"
    """How the token request carries the grant: ``form`` (RFC 6749 ``client_secret_post``)
    or ``json`` (for a product that documents only that: Exabeam, FT-021)."""

    @model_validator(mode="after")
    def _one(self) -> Self:
        if (self.token_path is None) == (self.token_url is None):
            msg = "an OAuth client names a tokenPath or a tokenUrl"
            raise ValueError(msg)
        return self


class InstanceDocument(DocumentModel):
    endpoint: EndpointDocument
    tenant: Tenant
    secrets: dict[SlotName, Reference] = Field(min_length=1, max_length=MAX_SLOTS)
    """Slot of the definition -> secret reference (never a value, CON1)."""
    oauth: OAuthDocument | None = None
    attributes: dict[AttributeName, AttributeValue] = Field(
        default_factory=dict, max_length=MAX_ATTRIBUTES
    )
    """Further non-secret values templates read as ``instance.<name>``."""
    enabled: bool = True
    """``false``: the instance is off; the broker refuses every call (``instance_stopped``)."""


class InstancesDocument(DocumentModel):
    schema_version: int
    instances: dict[ConnectorId, InstanceDocument] = Field(max_length=MAX_INSTANCES)


class StepsDocument(DocumentModel):
    """Every step written out: ``builtin``, a connector id or ``builtin+<connector>``
    (``track`` is always KNOTS)."""

    detect: StepProviderId
    investigate: StepProviderId
    act: StepProviderId


class ProvidersDocument(DocumentModel):
    schema_version: int
    capabilities: dict[Capability, StepsDocument]
