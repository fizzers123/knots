"""Minimal HTTP server for ``/healthz``, ``/readyz`` and ``/metrics`` (NFR-15).

``/metrics`` serves the default ``prometheus_client`` registry of the worker process (the
signal intake, detection and action metrics). Their labels are connector ids and fixed
reason codes, never signal or ticket content.

``/readyz`` carries ``"warnings": ["bronze_disabled"]`` while ``VIBESOAR_BRONZE_ENABLED``
is ``false`` (an emergency setting, LY-011): the worker is ready, but the intake keeps no
Bronze copy, so monitoring sees the mode.

``/readyz`` also lists ``connector_unavailable:<id>`` for every content connector this
process cannot call (nothing loadable, every version refused, the instance refused, or an
emergency stop; ADR 0018 CG18, CN-021). That never makes the worker unready: only the
connector's own sections show unavailable.

``/readyz`` carries ``layers_backend_unavailable`` while an activated external layer backend
is not loaded in this process (LY-022: adapter missing, or its version or configuration
differs from the activation; the loader fails closed and the hot path is unaffected).

``/readyz`` lists the kernel host's warnings (NB-014): ``kernels_lease_down`` while the
lease connection is down, ``kernel_unavailable:<kernel id>`` for a held kernel that could
not start (it retries after its backoff). They come from the host's memory, never from a
kernel, so ``/readyz`` never waits on one (ND7), and they never make the worker unready.
Without a host (``VIBESOAR_KERNELS_ENABLED=false``, the default) there are none. With the
host's Gold runtime (NB-034) it also lists ``gold_failing:<capability>`` while the last Gold
tick of a capability whose lease this process holds wrote nothing (its Gold stays readable,
only less fresh).

``/readyz`` lists the drop controls of Bronze on notebooks (NB-023):
``bronze_unaccounted:<source>`` while a sealed intake item of the source has no outcome
10 minutes after its seal, ``source_stale:<source>`` while the source's last 3 PROD intake
ticks sealed nothing and fetched nothing. From memory only; never unready.

``/readyz`` names the configuration domains that are down (AN-049, NFR-12):

- only scoped domains (``sla``, ``compliance``, ``privacy``, ``insider``) down: 200
  ``{"status":"degraded","configDegraded":["sla"]}``; the jobs that need them are refused
  and retried, every other job runs;
- an unscoped domain (``connectors``, ``detection``, ``response``) down: 503
  ``{"status":"config_unavailable","configUnavailable":[...]}`` naming every domain down;
- RBAC itself down: 503 ``{"status":"config_unavailable"}``, as before.

Domain ids only, never a value of a version.

``/readyz`` names the connector CA this process trusts (AN-052, NFR-09):
``"connectorCa":["sha256:<hex>",...]``, the SHA-256 fingerprint of each CA certificate of
``VIBESOAR_CONNECTOR_CA_FILE`` checked at start (public data; never the path, the PEM or a
key), and nothing without a CA file. The configured file is checked again on every probe: a
file that can no longer be read or no longer passes the checks (deleted, replaced, a CA
expired) adds the warning ``connector_ca_refused:<reason code>``. That never makes the
worker unready: the transports keep the bundle checked at start, only connector egress is
concerned, and the next start refuses the file (NFR-12).
"""

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest

from vibesoar_connector_sdk.ca_bundle import ConnectorCaReadiness, connector_ca_readiness
from vibesoar_layers.settings import load_settings

BRONZE_DISABLED = "bronze_disabled"


def default_warnings() -> list[str]:
    """Bronze switched off, and the SOC's suppressions switched off (FT-030:
    ``suppressions_disabled`` while ``VIBESOAR_SUPPRESSIONS_ENABLED=false``)."""
    from vibesoar_worker.suppressions.settings import readiness_warnings

    return [*([] if load_settings().enabled else [BRONZE_DISABLED]), *readiness_warnings()]


def kernel_warnings() -> list[str]:
    """The kernel host's warnings, if this process runs one (NB-014), and its Gold
    runtime's (NB-034)."""
    from vibesoar_worker.connectors.notebooks import current
    from vibesoar_worker.kernels.host import readiness_warnings

    runtime = current()
    gold = runtime.gold if runtime is not None else None
    return [*readiness_warnings(), *(gold.readiness_warnings() if gold is not None else [])]


def bronze_warnings() -> list[str]:
    """The drop controls of Bronze on notebooks, if this process runs them (NB-023)."""
    from vibesoar_worker.kernels.accounting import readiness_warnings

    return readiness_warnings()


def connector_warnings() -> list[str]:
    """``connector_unavailable:<id>`` of this process's activation runtime (CN-021)."""
    from vibesoar_worker.connectors.activation import readiness_warnings

    return readiness_warnings()


class ConfigHealthView(Protocol):
    """What the configuration runtime reports (``vibesoar_worker.config.ConfigHealth``)."""

    @property
    def blocked(self) -> bool: ...
    @property
    def degraded(self) -> tuple[str, ...]: ...
    @property
    def unavailable(self) -> tuple[str, ...]: ...


@dataclass
class HealthState:
    ready: bool = False
    config: Callable[[], bool] | None = None
    """The RBAC version is loaded (CF-021); none loadable: ``config_unavailable`` (G16)."""
    config_health: Callable[[], ConfigHealthView] | None = None
    """The domains that are down (AN-049): ``configDegraded`` and ``configUnavailable``."""
    warnings: list[str] = field(default_factory=default_warnings)
    """Shown on ``/readyz``; they never make the worker unready."""
    connectors: Callable[[], list[str]] | None = connector_warnings
    """The connectors this process cannot call (CG18), added to the warnings."""
    extra_warnings: Callable[[], list[str]] | None = None
    """Warnings that change while the process runs (the layer backend loader, LY-022)."""
    kernels: Callable[[], list[str]] | None = kernel_warnings
    """The kernel host's warnings (NB-014); in memory only."""
    bronze: Callable[[], list[str]] | None = bronze_warnings
    """Unaccounted Bronze items and stale sources (NB-023); in memory only."""
    connector_ca: Callable[[], ConnectorCaReadiness] | None = connector_ca_readiness
    """The connector CA's fingerprints and a refusal of the file now (AN-052)."""

    def current_warnings(self) -> list[str]:
        extra = self.extra_warnings() if self.extra_warnings is not None else []
        connectors = _warnings_never_failing(self.connectors)
        kernels = _warnings_never_failing(self.kernels)
        bronze = _warnings_never_failing(self.bronze)
        return sorted({*self.warnings, *connectors, *extra, *kernels, *bronze})


def _config_domains(state: HealthState, answer: dict[str, str | list[str]], *, ok: bool) -> None:
    """``degraded`` with ``configDegraded`` while ready, ``configUnavailable`` while not."""
    if state.config_health is None or not state.ready:
        return
    health = state.config_health()
    if ok and health.degraded:
        answer["status"] = "degraded"
        answer["configDegraded"] = list(health.degraded)
    elif not ok and health.unavailable:
        answer["configUnavailable"] = list(health.unavailable)


CONNECTOR_CA_REFUSED = "connector_ca_refused"


def _connector_ca(state: HealthState, answer: dict[str, str | list[str]]) -> list[str]:
    """``connectorCa`` (the fingerprints) into ``answer``; the refusal as a warning."""
    if state.connector_ca is None:
        return []
    readiness = state.connector_ca()
    if readiness.fingerprints:
        answer["connectorCa"] = list(readiness.fingerprints)
    if readiness.refusal is None:
        return []
    return [f"{CONNECTOR_CA_REFUSED}:{readiness.refusal.value}"]


def _warnings_never_failing(report: Callable[[], list[str]] | None) -> list[str]:
    """A report's warnings; readiness never fails on a report that raises."""
    if report is None:
        return []
    try:
        return report()
    except Exception:
        return []


async def serve_health(state: HealthState, host: str, port: int) -> asyncio.Server:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await asyncio.wait_for(reader.readline(), timeout=5)
            parts = request_line.decode("latin-1").split()
            path = parts[1] if len(parts) >= 2 else ""
            content_type = "application/json"
            if path == "/healthz":
                status, body = "200 OK", b'{"status":"ok"}'
            elif path == "/metrics":
                status, body = "200 OK", generate_latest(REGISTRY)
                content_type = CONTENT_TYPE_LATEST
            elif path == "/readyz":
                config_ok = state.config is None or state.config()
                ok = state.ready and config_ok
                status = "200 OK" if ok else "503 Service Unavailable"
                status_text = "ok" if ok else "waiting_for_database"
                if state.ready and not config_ok:
                    status_text = "config_unavailable"
                answer: dict[str, str | list[str]] = {"status": status_text}
                _config_domains(state, answer, ok=ok)
                warnings = sorted({*state.current_warnings(), *_connector_ca(state, answer)})
                if warnings:
                    answer["warnings"] = warnings
                body = json.dumps(answer, separators=(",", ":")).encode()
            else:
                status, body = "404 Not Found", b'{"status":"not_found"}'
            head = (
                f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            )
            writer.write(head.encode("latin-1") + body)
            await writer.drain()
        except (TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    return await asyncio.start_server(handle, host, port)
