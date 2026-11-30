"""Pydantic models for everything the IdP sends, and the mapping to KNOTS identities."""

import re
from collections.abc import Collection
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from vibesoar_contracts.enums import Classification, Role

USER_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
GROUP_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


class _IdpModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class ProviderMetadata(_IdpModel):
    """The parts of ``/.well-known/openid-configuration`` the API uses."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    end_session_endpoint: str | None = None


class TokenResponse(_IdpModel):
    """Token endpoint answer. Its values are secrets: never log or return them."""

    id_token: str = Field(min_length=1, repr=False)
    access_token: str = Field(min_length=1, repr=False)
    token_type: str
    refresh_token: str | None = Field(default=None, min_length=1, max_length=8192, repr=False)
    """Kept server side in the session only, to re-read eligibility (LV-040)."""


class TokenErrorResponse(_IdpModel):
    error: str = Field(max_length=100)


class RealmAccess(_IdpModel):
    roles: list[str] = Field(default_factory=list)


class IdTokenClaims(_IdpModel):
    iss: str
    sub: str = Field(min_length=1)
    aud: str | list[str]
    exp: int
    iat: int
    nonce: str | None = None
    azp: str | None = None
    auth_time: int | None = None
    acr: str | None = None
    amr: list[str] = Field(default_factory=list)
    preferred_username: str | None = None
    name: str | None = None
    roles: list[str] = Field(default_factory=list)
    """Flat realm role list from the ``vibesoar`` client mapper."""
    realm_access: RealmAccess | None = None
    """Keycloak default location of realm roles, used as a fallback."""
    groups: list[str] = Field(default_factory=list)
    clearance: str | None = None
    """Highest ticket classification the user may see (user attribute in the IdP)."""
    knots_default_role: str | None = Field(default=None, max_length=40)
    """The role a KNOTS session starts with (user attribute, LV-040 R1). Ignored unless it
    names an eligible role."""

    @property
    def audiences(self) -> list[str]:
        return [self.aud] if isinstance(self.aud, str) else list(self.aud)


def mfa_methods(
    claims: IdTokenClaims, *, amr_values: Collection[str], acr_values: Collection[str]
) -> tuple[str, ...]:
    """Second factors the IdP vouches for. Empty means no MFA (NFR-03)."""
    methods = [m for m in claims.amr if m in amr_values]
    if claims.acr is not None and claims.acr in acr_values:
        methods.append(f"acr:{claims.acr}")
    return tuple(methods)


@dataclass(frozen=True)
class Identity:
    user_id: str
    display_name: str
    roles: frozenset[Role]
    """The roles the person is **eligible** for (realm roles). Not what they work in."""
    group_ids: frozenset[str]
    max_classification: Classification
    default_role_hint: str | None = None


class IdentityError(ValueError):
    """The token does not describe a usable KNOTS user."""


def identity_from_claims(claims: IdTokenClaims) -> Identity:
    """Map IdP claims to a KNOTS identity. Unknown roles are dropped (deny by default)."""
    user_id = (claims.preferred_username or "").strip().lower()
    if not USER_ID_RE.fullmatch(user_id):
        raise IdentityError("preferred_username is missing or not a valid user id")
    raw_roles = set(claims.roles)
    if claims.realm_access is not None:
        raw_roles.update(claims.realm_access.roles)
    known = {r.value for r in Role}
    roles = frozenset(Role(r) for r in raw_roles if r in known)
    groups = frozenset(g.lstrip("/") for g in claims.groups if GROUP_ID_RE.fullmatch(g.lstrip("/")))
    clearance_values = {c.value for c in Classification}
    clearance = (
        Classification(claims.clearance)
        if claims.clearance in clearance_values
        else Classification.INTERNAL
    )
    display_name = (claims.name or "").strip()[:200] or user_id
    return Identity(user_id, display_name, roles, groups, clearance, claims.knots_default_role)
