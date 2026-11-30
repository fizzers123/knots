"""A fake Azure Key Vault and the Entra ID token endpoint it trusts (FT-060).

Modelled on the public documentation of the Microsoft identity platform (OAuth 2.0 client
credentials flow) and the Key Vault REST API (Get Secret, Set Secret, error codes):

``FakeEntraTokenIssuer`` (mounted, for example, at ``/entra``):

- ``POST /{tenant}/oauth2/v2.0/token`` (form: ``grant_type=client_credentials``,
  ``client_id``, ``client_secret``, ``scope``): ``{"token_type": "Bearer", "expires_in": n,
  "ext_expires_in": n, "access_token": "..."}``. Errors as Entra answers them:
  ``invalid_request`` (AADSTS90002, unknown tenant), ``unsupported_grant_type``,
  ``unauthorized_client`` (AADSTS700016, unknown application), ``invalid_client``
  (AADSTS7000215, wrong secret, ``401``), ``invalid_scope`` (AADSTS70011). Only the scope
  ``https://vault.azure.net/.default`` is issued. Tokens are opaque random strings (real
  ones are JWTs), held in memory with their tenant, client and expiry.

``FakeKeyVault`` (mounted, for example, at ``/keyvault``):

- ``GET /secrets/{name}`` and ``GET /secrets/{name}/{version}`` with ``api-version``: the
  secret bundle ``{"value", "id", "attributes": {"enabled", "created", "updated",
  "recoveryLevel"}, "tags"}``; ``PUT /secrets/{name}`` with ``{"value"}``: a new version.
- ``401 Unauthorized`` without a token, with an unknown, expired or other tenant's token
  (``WWW-Authenticate: Bearer authorization=..., resource="https://vault.azure.net"``);
  ``403 Forbidden`` / inner ``AccessDenied`` when the application lacks the ``get`` (or
  ``set``) permission of the vault's access policy; ``403 Forbidden`` / inner
  ``SecretDisabled`` for a disabled secret; ``404 SecretNotFound``; ``400 BadParameter``
  without ``api-version``; ``429 Throttled`` and ``500`` / hang as faults.

Nothing is logged.
"""

import asyncio
import re
import secrets
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final

from pydantic import JsonValue

from vibesoar_connectors_mock.secret_stores.asgi import AsgiApp, Request, Response

Clock = Callable[[], float]
VAULT_SCOPE: Final = "https://vault.azure.net/.default"
_TOKEN_PATH: Final = re.compile(r"^/(?P<tenant>[A-Za-z0-9.-]{1,254})/oauth2/v2\.0/token$")
_SECRET_PATH: Final = re.compile(
    r"^/secrets/(?P<name>[0-9A-Za-z-]{1,127})(?:/(?P<version>[0-9a-f]{32}))?/?$"
)


def _oauth_error(status: int, error: str, aadsts: int, description: str) -> Response:
    return Response(
        status,
        {
            "error": error,
            "error_description": f"AADSTS{aadsts}: {description}",
            "error_codes": [aadsts],
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%SZ"),
            "trace_id": str(uuid.uuid4()),
            "correlation_id": str(uuid.uuid4()),
        },
    )


@dataclass(frozen=True)
class IssuedToken:
    tenant_id: str
    client_id: str
    expires_at: float


@dataclass
class FakeEntraTokenIssuer:
    """The client credentials grant of a fake Entra ID (see the module docstring)."""

    clock: Clock = time.monotonic
    token_lifetime: int = 3599
    issued: int = 0
    _clients: dict[tuple[str, str], str] = field(default_factory=dict)
    _tokens: dict[str, IssuedToken] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"FakeEntraTokenIssuer(clients={len(self._clients)})"

    @property
    def app(self) -> AsgiApp:
        return AsgiApp(self.handle)

    def add_client(self, tenant_id: str, client_id: str) -> str:
        """Register (or give a new secret to) an application; returns its client secret."""
        secret = secrets.token_urlsafe(30)
        self._clients[(tenant_id, client_id)] = secret
        return secret

    def token(self, presented: str) -> IssuedToken | None:
        """The live token, or ``None`` when unknown or expired."""
        found = self._tokens.get(presented)
        if found is None or self.clock() >= found.expires_at:
            return None
        return found

    def expire_tokens(self) -> None:
        self._tokens.clear()

    async def handle(self, request: Request) -> Response:
        matched = _TOKEN_PATH.fullmatch(request.path)
        if matched is None or request.method != "POST":
            return Response(404, {"error": "not_found"})
        tenant = matched["tenant"]
        if not any(t == tenant for t, _ in self._clients):
            return _oauth_error(400, "invalid_request", 90002, f"Tenant '{tenant}' not found.")
        form = request.form()
        if form.get("grant_type") != "client_credentials":
            return _oauth_error(
                400, "unsupported_grant_type", 70003, "The app requested an unsupported grant type."
            )
        client_id = form.get("client_id", "")
        expected = self._clients.get((tenant, client_id))
        if expected is None:
            return _oauth_error(
                400, "unauthorized_client", 700016, "Application not found in the directory."
            )
        if not secrets.compare_digest(expected, form.get("client_secret", "")):
            return _oauth_error(401, "invalid_client", 7000215, "Invalid client secret provided.")
        if form.get("scope") != VAULT_SCOPE:
            return _oauth_error(400, "invalid_scope", 70011, "The provided scope is not valid.")
        token = secrets.token_urlsafe(48)
        self._tokens[token] = IssuedToken(tenant, client_id, self.clock() + self.token_lifetime)
        self.issued += 1
        return Response(
            200,
            {
                "token_type": "Bearer",
                "expires_in": self.token_lifetime,
                "ext_expires_in": self.token_lifetime,
                "access_token": token,
            },
        )


class KeyVaultFault(StrEnum):
    THROTTLED = "throttled"
    SERVER_ERROR = "server_error"
    HANG = "hang"


@dataclass
class _Version:
    version: str
    value: str
    created: int
    enabled: bool = True


def _kv_error(status: int, code: str, message: str, inner: str | None = None) -> Response:
    error: dict[str, JsonValue] = {"code": code, "message": message}
    if inner is not None:
        error["innererror"] = {"code": inner}
    return Response(status, {"error": error})


@dataclass
class FakeKeyVault:
    """One vault of one tenant, with an access policy per application."""

    issuer: FakeEntraTokenIssuer
    tenant_id: str
    vault_url: str = "https://kv-knots-demo.vault.example"
    """Only used in the ``id`` of a bundle."""
    authority_url: str = "https://login.microsoftonline.com"
    hang_seconds: float = 30.0
    fault: KeyVaultFault | None = None
    reads: int = 0
    _permissions: dict[str, frozenset[str]] = field(default_factory=dict)
    _secrets: dict[str, list[_Version]] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"FakeKeyVault(secrets={len(self._secrets)})"

    @property
    def app(self) -> AsgiApp:
        return AsgiApp(self.handle)

    def grant(self, client_id: str, permissions: frozenset[str] = frozenset({"get"})) -> None:
        """The access policy's secret permissions of an application (``get``, ``set``)."""
        self._permissions[client_id] = permissions

    def set_secret(self, name: str, value: str) -> str:
        """A new current version; returns its version id."""
        version = uuid.uuid4().hex
        self._secrets.setdefault(name, []).append(
            _Version(version, value, int(datetime.now(UTC).timestamp()))
        )
        return version

    def disable(self, name: str) -> None:
        self._secrets[name][-1].enabled = False

    def delete(self, name: str) -> None:
        del self._secrets[name]

    async def handle(self, request: Request) -> Response:
        matched = _SECRET_PATH.fullmatch(request.path)
        if matched is None:
            return _kv_error(404, "NotFound", "The requested resource was not found.")
        presented = request.bearer()
        issued = self.issuer.token(presented) if presented is not None else None
        if issued is None or issued.tenant_id != self.tenant_id:
            message = (
                "AKV10000: Request is missing a Bearer or PoP token."
                if presented is None
                else "AKV10022: Invalid token."
            )
            return Response(
                401,
                {"error": {"code": "Unauthorized", "message": message}},
                {
                    "WWW-Authenticate": (
                        f'Bearer authorization="{self.authority_url}/{self.tenant_id}", '
                        'resource="https://vault.azure.net"'
                    )
                },
            )
        if "api-version" not in request.query:
            return _kv_error(400, "BadParameter", "The api-version query parameter is missing.")
        if self.fault is not None:
            return await self._fault()
        name, version = matched["name"], matched["version"]
        if request.method == "GET":
            return self._get(issued, name, version)
        if request.method == "PUT" and version is None:
            return self._set(issued, request, name)
        return _kv_error(405, "BadParameter", "The method is not allowed.")

    async def _fault(self) -> Response:
        if self.fault is KeyVaultFault.HANG:
            await asyncio.sleep(self.hang_seconds)
        if self.fault is KeyVaultFault.THROTTLED:
            return Response(
                429,
                {"error": {"code": "Throttled", "message": "Request was not processed."}},
                {"Retry-After": "10"},
            )
        return _kv_error(500, "InternalServerError", "An internal error occurred.")

    def _denied(self, issued: IssuedToken, permission: str) -> Response | None:
        if permission in self._permissions.get(issued.client_id, frozenset()):
            return None
        return _kv_error(
            403,
            "Forbidden",
            f"The application does not have secrets {permission} permission on this key vault.",
            "AccessDenied",
        )

    def _bundle(self, name: str, found: _Version) -> dict[str, JsonValue]:
        return {
            "value": found.value,
            "id": f"{self.vault_url}/secrets/{name}/{found.version}",
            "attributes": {
                "enabled": found.enabled,
                "created": found.created,
                "updated": found.created,
                "recoveryLevel": "Recoverable+Purgeable",
                "recoverableDays": 90,
            },
            "tags": {},
        }

    def _get(self, issued: IssuedToken, name: str, version: str | None) -> Response:
        denied = self._denied(issued, "get")
        if denied is not None:
            return denied
        self.reads += 1
        versions = self._secrets.get(name, [])
        found = (
            versions[-1]
            if version is None and versions
            else next((v for v in versions if v.version == version), None)
        )
        if found is None:
            return _kv_error(
                404,
                "SecretNotFound",
                f"A secret with (name/id) {name} was not found in this key vault.",
            )
        if not found.enabled:
            return _kv_error(
                403,
                "Forbidden",
                "Operation get is not allowed on a disabled secret.",
                "SecretDisabled",
            )
        return Response(200, self._bundle(name, found))

    def _set(self, issued: IssuedToken, request: Request, name: str) -> Response:
        denied = self._denied(issued, "set")
        if denied is not None:
            return denied
        body = request.json()
        value = body.get("value") if isinstance(body, dict) else None
        if not isinstance(value, str):
            return _kv_error(400, "BadParameter", "Property value is required.")
        self.set_secret(name, value)
        return Response(200, self._bundle(name, self._secrets[name][-1]))


__all__ = ["VAULT_SCOPE", "FakeEntraTokenIssuer", "FakeKeyVault", "IssuedToken", "KeyVaultFault"]
