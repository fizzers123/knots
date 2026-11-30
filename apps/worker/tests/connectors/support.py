"""Helpers of the loader tests: an in-process mock world over ASGI, a transport that
records what the product saw (hashes of header values and bodies), and a loader bound to
them.
"""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import httpx

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import EgressPolicy
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker import connectors

DEFINITIONS = Path(__file__).parent / "definitions"
WORLD_URL = "http://mock-world"
EGRESS = EgressPolicy(["mock-world"])
REQUESTER = "smoke-analyst"
APPROVER = "smoke-approver"
SECOND_APPROVER = "smoke-approver-two"
TICKET = "SEC-INC-0001"
NOW = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)


@dataclass(frozen=True)
class Wire:
    """One request as the product saw it. Header values are kept as hashes."""

    method: str
    path: str
    query: tuple[tuple[str, str], ...]
    headers: tuple[tuple[str, str], ...]
    body_sha256: str


@dataclass
class Recorder(httpx.AsyncBaseTransport):
    inner: httpx.AsyncBaseTransport
    seen: list[Wire] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        self.seen.append(
            Wire(
                request.method,
                request.url.path,
                tuple(sorted(request.url.params.multi_items())),
                tuple(
                    sorted(
                        (k.lower(), sha256(v.encode()).hexdigest()[:16])
                        for k, v in request.headers.items()
                    )
                ),
                sha256(body).hexdigest(),
            )
        )
        return await self.inner.handle_async_request(request)


def world_transport_for(
    secrets_file: Path, tmp_path: Path, *, generate: bool = False
) -> httpx.ASGITransport:
    """A fresh PROD world of the mock world, served in process (deterministic: a fixed
    clock; ``generate`` lets the sources publish their daily rhythm)."""
    admin_file = tmp_path / f"admin-{len(list(tmp_path.glob('admin-*')))}.json"
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=lambda: NOW)
    sources = build_sources(generate=generate, scheduled_outages=False, now=lambda: NOW)
    worlds = Worlds(World("prod", suite, sources, "inventory", "off"))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=worlds,
    )
    return httpx.ASGITransport(app=app)


def loader(
    secrets_file: Path,
    baseline_dir: Path,
    transport: httpx.AsyncBaseTransport | None,
    source: connectors.ConnectorSource = connectors.ConnectorSource.CONTENT_BASELINE,
    egress: EgressPolicy | None = EGRESS,
) -> connectors.ConnectorLoader:
    return connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=source,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
        egress=egress,
        transport=transport,
    )


def token_values(secrets_file: Path) -> list[str]:
    data: dict[str, str] = json.loads(secrets_file.read_text())
    return list(data.values())
