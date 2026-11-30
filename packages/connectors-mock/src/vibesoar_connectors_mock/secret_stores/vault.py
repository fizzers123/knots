"""A Vault-API mock: the parts of the HashiCorp Vault / OpenBao HTTP API KNOTS uses (FT-060).

Modelled on the public API documentation (KV secrets engine version 2, AppRole auth method,
token auth method, ``sys/health``):

- ``GET /v1/sys/health``: ``200`` unsealed, ``503`` sealed;
- ``POST /v1/auth/approle/login`` with ``role_id`` and ``secret_id``: a service token with the
  role's policies, ``lease_duration`` = the role's ``token_ttl``, renewable; a wrong pair is
  ``400 {"errors": ["invalid role or secret ID"]}``;
- ``POST /v1/auth/token/renew-self`` (``X-Vault-Token``): a fresh lease of ``token_ttl``,
  capped at ``token_max_ttl`` from the login; an expired or revoked token is ``403``;
- ``GET /v1/<mount>/data/<path>``: ``{"data": {"data": {...}, "metadata": {"version": n}}}``,
  the latest version; ``404 {"errors": []}`` when the path has none or the latest is
  deleted; ``403 {"errors": ["permission denied"]}`` without a valid token or the
  ``read`` capability;
- ``POST``/``PUT /v1/<mount>/data/<path>`` with ``{"data": {...}}``: a new version (needs
  ``create`` or ``update``), so a seed script works against the mock and OpenBao alike.

Policies are path globs as in Vault (``secret/data/knots/*``; a trailing ``*`` is a prefix,
anything else exact) with capabilities. Tokens are opaque random strings (``hvs.``
prefix), held in memory with a monotonic clock that tests can drive. Faults (``sealed``,
``server_error``, ``rate_limit``, ``hang``) answer every route but ``sys/health`` until
cleared. Nothing is logged.
"""

import asyncio
import secrets
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final

from pydantic import JsonValue

from vibesoar_connectors_mock.secret_stores.asgi import AsgiApp, Request, Response

Clock = Callable[[], float]
DENIED: Final = Response(403, {"errors": ["permission denied"]})
NOT_FOUND: Final = Response(404, {"errors": []})


class VaultFault(StrEnum):
    SEALED = "sealed"
    SERVER_ERROR = "server_error"
    RATE_LIMIT = "rate_limit"
    HANG = "hang"


@dataclass(frozen=True)
class VaultPolicy:
    """One path rule of a Vault policy: ``path "<glob>" { capabilities = [...] }``."""

    path: str
    capabilities: frozenset[str] = frozenset({"read"})

    def allows(self, path: str, capability: str) -> bool:
        if capability not in self.capabilities:
            return False
        if self.path.endswith("*"):
            return path.startswith(self.path[:-1])
        return path == self.path


@dataclass
class _Role:
    role_id: str
    secret_ids: set[str]
    policies: tuple[VaultPolicy, ...]
    token_ttl: int
    token_max_ttl: int


@dataclass
class _Token:
    policies: tuple[VaultPolicy, ...]
    ttl: int
    expires_at: float | None
    """``None``: no expiry (a seeding token, like ``vault token create -period=0``)."""
    max_expires_at: float | None
    role: str | None


@dataclass
class _Version:
    data: dict[str, str]
    created: str
    deleted: bool = False


@dataclass
class VaultCounters:
    logins: int = 0
    renewals: int = 0
    reads: int = 0
    writes: int = 0


@dataclass
class FakeVault:
    """In-memory Vault with one KV v2 mount (``kv_mount``) and the AppRole auth method."""

    kv_mount: str = "secret"
    approle_mount: str = "approle"
    clock: Clock = time.monotonic
    hang_seconds: float = 30.0
    counters: VaultCounters = field(default_factory=VaultCounters)
    fault: VaultFault | None = None
    _roles: dict[str, _Role] = field(default_factory=dict)
    _tokens: dict[str, _Token] = field(default_factory=dict)
    _kv: dict[str, list[_Version]] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"FakeVault(roles={len(self._roles)}, paths={len(self._kv)})"

    @property
    def app(self) -> AsgiApp:
        return AsgiApp(self.handle)

    def add_approle(
        self,
        name: str,
        policies: tuple[VaultPolicy, ...],
        *,
        token_ttl: int = 3600,
        token_max_ttl: int = 4 * 3600,
    ) -> tuple[str, str]:
        """Create a role; returns its ``(role_id, secret_id)``."""
        role_id = str(uuid.uuid4())
        secret_id = str(uuid.uuid4())
        self._roles[name] = _Role(role_id, {secret_id}, policies, token_ttl, token_max_ttl)
        return role_id, secret_id

    def new_secret_id(self, name: str) -> str:
        """A further secret id for the role (rotation: the old one stays valid until revoked)."""
        secret_id = str(uuid.uuid4())
        self._roles[name].secret_ids.add(secret_id)
        return secret_id

    def revoke_secret_id(self, name: str, secret_id: str) -> None:
        self._roles[name].secret_ids.discard(secret_id)

    def create_token(self, policies: tuple[VaultPolicy, ...]) -> str:
        """A token without expiry, for seeding (``vault token create``)."""
        token = f"hvs.{secrets.token_urlsafe(24)}"
        self._tokens[token] = _Token(policies, 0, None, None, None)
        return token

    def revoke_tokens(self) -> None:
        """Every token is revoked (``vault token revoke`` on all), seeding tokens included."""
        self._tokens.clear()

    def put(self, path: str, data: Mapping[str, str]) -> int:
        """Write a new version of ``<mount>/data/<path>``; returns its version number."""
        versions = self._kv.setdefault(path, [])
        versions.append(_Version(dict(data), datetime.now(UTC).isoformat()))
        return len(versions)

    def delete_latest(self, path: str) -> None:
        """Soft-delete the latest version (``vault kv delete``)."""
        self._kv[path][-1].deleted = True

    def versions(self, path: str) -> int:
        return len(self._kv.get(path, []))

    async def handle(self, request: Request) -> Response:
        path = request.path
        if path == "/v1/sys/health" and request.method in ("GET", "HEAD"):
            sealed = self.fault is VaultFault.SEALED
            return Response(
                503 if sealed else 200,
                {"initialized": True, "sealed": sealed, "standby": False, "version": "mock"},
            )
        if self.fault is not None:
            return await self._fault()
        if path == f"/v1/auth/{self.approle_mount}/login" and request.method == "POST":
            return self._login(request)
        if path == "/v1/auth/token/renew-self" and request.method in ("POST", "PUT"):
            return self._renew(request)
        prefix = f"/v1/{self.kv_mount}/data/"
        if path.startswith(prefix) and len(path) > len(prefix):
            kv_path = path[len(prefix) :]
            if request.method == "GET":
                return self._read(request, kv_path)
            if request.method in ("POST", "PUT"):
                return self._write(request, kv_path)
        return Response(404, {"errors": ["no handler for route"]})

    async def _fault(self) -> Response:
        if self.fault is VaultFault.HANG:
            await asyncio.sleep(self.hang_seconds)
            return Response(503, {"errors": ["Vault is sealed"]})
        if self.fault is VaultFault.RATE_LIMIT:
            return Response(429, {"errors": ["request path: rate limit quota exceeded"]})
        if self.fault is VaultFault.SERVER_ERROR:
            return Response(500, {"errors": ["internal error"]})
        return Response(503, {"errors": ["Vault is sealed"]})

    def _envelope(
        self, *, data: JsonValue = None, auth: JsonValue = None, warnings: JsonValue = None
    ) -> dict[str, JsonValue]:
        return {
            "request_id": str(uuid.uuid4()),
            "lease_id": "",
            "renewable": False,
            "lease_duration": 0,
            "data": data,
            "wrap_info": None,
            "warnings": warnings,
            "auth": auth,
        }

    def _auth(self, token: str, entry: _Token, lease: int) -> JsonValue:
        names: list[JsonValue] = ["default", *(p.path for p in entry.policies)]
        return {
            "client_token": token,
            "accessor": secrets.token_urlsafe(18),
            "policies": names,
            "token_policies": names,
            "metadata": {"role_name": entry.role or ""},
            "lease_duration": lease,
            "renewable": True,
            "entity_id": "",
            "token_type": "service",
            "orphan": True,
        }

    def _login(self, request: Request) -> Response:
        body = request.json()
        role_id = body.get("role_id") if isinstance(body, dict) else None
        secret_id = body.get("secret_id") if isinstance(body, dict) else None
        found = next(
            (
                (name, role)
                for name, role in self._roles.items()
                if secrets.compare_digest(role.role_id, role_id if isinstance(role_id, str) else "")
            ),
            None,
        )
        if (
            found is None
            or not isinstance(secret_id, str)
            or not any(secrets.compare_digest(s, secret_id) for s in found[1].secret_ids)
        ):
            return Response(400, {"errors": ["invalid role or secret ID"]})
        name, role = found
        now = self.clock()
        token = f"hvs.{secrets.token_urlsafe(24)}"
        entry = _Token(
            role.policies, role.token_ttl, now + role.token_ttl, now + role.token_max_ttl, name
        )
        self._tokens[token] = entry
        self.counters.logins += 1
        return Response(200, self._envelope(auth=self._auth(token, entry, role.token_ttl)))

    def _token(self, request: Request) -> tuple[str, _Token] | None:
        presented = request.headers.get("x-vault-token")
        if not presented:
            return None
        entry = self._tokens.get(presented)
        if entry is None:
            return None
        if entry.expires_at is not None and self.clock() >= entry.expires_at:
            del self._tokens[presented]
            return None
        return presented, entry

    def _renew(self, request: Request) -> Response:
        found = self._token(request)
        if found is None:
            return DENIED
        token, entry = found
        if entry.expires_at is None or entry.max_expires_at is None:
            return Response(400, {"errors": ["lease is not renewable"]})
        now = self.clock()
        lease = int(min(entry.ttl, entry.max_expires_at - now))
        if lease <= 0:
            del self._tokens[token]
            return DENIED
        entry.expires_at = now + lease
        self.counters.renewals += 1
        warnings: JsonValue = (
            ["TTL of the token is capped by its max TTL"] if lease < entry.ttl else None
        )
        return Response(
            200, self._envelope(auth=self._auth(token, entry, lease), warnings=warnings)
        )

    def _allowed(self, entry: _Token, path: str, *capabilities: str) -> bool:
        full = f"{self.kv_mount}/data/{path}"
        return any(p.allows(full, c) for p in entry.policies for c in capabilities)

    def _read(self, request: Request, path: str) -> Response:
        found = self._token(request)
        if found is None or not self._allowed(found[1], path, "read"):
            return DENIED
        self.counters.reads += 1
        versions = self._kv.get(path)
        if not versions:
            return NOT_FOUND
        latest = versions[-1]
        metadata: dict[str, JsonValue] = {
            "created_time": latest.created,
            "custom_metadata": None,
            "deletion_time": latest.created if latest.deleted else "",
            "destroyed": False,
            "version": len(versions),
        }
        if latest.deleted:
            return Response(404, {"data": {"data": None, "metadata": metadata}})
        data: dict[str, JsonValue] = dict(latest.data)
        return Response(200, self._envelope(data={"data": data, "metadata": metadata}))

    def _write(self, request: Request, path: str) -> Response:
        found = self._token(request)
        if found is None or not self._allowed(found[1], path, "create", "update"):
            return DENIED
        body = request.json()
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            return Response(400, {"errors": ["no data provided"]})
        version = self.put(path, {k: v for k, v in data.items() if isinstance(v, str)})
        self.counters.writes += 1
        created = self._kv[path][-1].created
        return Response(
            200,
            self._envelope(
                data={
                    "created_time": created,
                    "custom_metadata": None,
                    "deletion_time": "",
                    "destroyed": False,
                    "version": version,
                }
            ),
        )


__all__ = ["FakeVault", "VaultCounters", "VaultFault", "VaultPolicy"]
