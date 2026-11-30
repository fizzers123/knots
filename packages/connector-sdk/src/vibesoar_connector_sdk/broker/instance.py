"""A connector instance: where one product runs (ADR 0018 section 2, K9).

Configuration, never content: the base URL (and the OAuth token URL), the non-secret
attributes templates may read (``instance.tenant``), the mapping of the definition's slot
to a secret **reference**, and whether the instance is enabled (the emergency stop, K18).
Until ADR 0017's ``connectors`` domain (CF-053) exists, the worker derives today's single
mock world instance from env (CN-014).

``repr`` shows the connector id only: neither the URL path, the attributes nor the
references reach a log line or an exception.
"""

import re
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from vibesoar_contracts.ids import ConnectorId, Slug

ATTRIBUTE_NAME: Final = r"^[A-Za-z][A-Za-z0-9_]{0,63}$"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class OAuthClient(BaseModel):
    """OAuth 2.0 client credentials of an instance. The client secret is the definition's
    slot (a reference); the token URL is checked against the egress allowlist (CG2)."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    token_url: str = Field(min_length=8, max_length=500)
    client_id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9._:@/-]+$")
    scope: str | None = Field(default=None, max_length=500, pattern=r"^[\x21-\x7e ]+$")
    grant_encoding: Literal["form", "json"] = "form"
    """How the token request carries the grant: ``form`` (RFC 6749 ``client_secret_post``,
    the default) or ``json`` (the same four fields as a JSON object, for a product that
    documents only that: Exabeam's ``POST /auth/v1/token``, FT-021)."""

    def __repr__(self) -> str:
        return "OAuthClient()"


class ConnectorInstance(BaseModel):
    """Where one product runs. Built by the instance resolver (CN-014, later CF-053)."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    connector_id: ConnectorId
    base_url: str = Field(min_length=8, max_length=500)
    attributes: dict[str, str] = Field(default_factory=dict, max_length=20)
    """Non-secret values templates may read as ``instance.<name>`` (the tenant)."""
    secret_refs: dict[Slug, str] = Field(default_factory=dict, max_length=10)
    """Slot -> secret reference. Only the broker reads it, only to ask the provider."""
    oauth: OAuthClient | None = None
    enabled: bool = True
    """``False``: stopped (K18); the broker refuses every call (``instance_stopped``)."""

    @model_validator(mode="after")
    def _values(self) -> Self:
        for name, value in self.attributes.items():
            if not re.fullmatch(ATTRIBUTE_NAME, name):
                msg = "an attribute name is a plain identifier"
                raise ValueError(msg)
            if len(value) > 256 or _CONTROL.search(value):
                msg = "an attribute value is one line of at most 256 characters"
                raise ValueError(msg)
        for reference in self.secret_refs.values():
            if not 1 <= len(reference) <= 200 or _CONTROL.search(reference):
                msg = "a secret reference is one line of at most 200 characters"
                raise ValueError(msg)
        return self

    def __repr__(self) -> str:
        return f"ConnectorInstance({self.connector_id!r}, enabled={self.enabled})"

    __str__ = __repr__


__all__ = ["ATTRIBUTE_NAME", "ConnectorInstance", "OAuthClient"]
