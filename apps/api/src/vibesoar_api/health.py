"""Liveness and readiness endpoints (NFR-15).

``/readyz`` names the content connectors this process cannot call in
``checks.connectors`` (``connector_unavailable:<id>``, comma-separated; ADR 0018 CG18,
CN-021): nothing loadable, every version refused, the instance refused, or an emergency
stop. That never fails readiness: only the connector's own sections show unavailable.

A configuration domain that fails closed only for its own routes (``sla``, ``compliance``;
FT-093, NFR-12) never fails readiness either: ``checks.config`` is ``degraded`` and
``checks.configDegraded`` names the domains (``sla,compliance``). RBAC or any other domain
with nothing loadable fails readiness (503, G16). ``checks.policyVersion`` names the RBAC
version this process decides with (CF-021). ``/healthz`` is always up.

``checks.suppressions`` is ``disabled`` while suppression matching is off (FT-030); it
never fails readiness. Readiness checks no database or queue.

``checks.connectorCa`` names the connector CA this process trusts (AN-052, NFR-09): the
SHA-256 fingerprint of each CA certificate of ``VIBESOAR_CONNECTOR_CA_FILE`` checked at
start, comma-separated (``sha256:<hex>,sha256:<hex>``; public data, never the path, the PEM
or a key); absent without a CA file. The configured file is checked again on every probe: a
file that can no longer be read or no longer passes the checks (deleted, replaced, a CA
expired), or a variable refused in a process that never configured it, answers
``connectorCa: refused:<reason code>`` with status ``degraded``, still 200. Only connector
egress is concerned and the transports keep the bundle checked at start; unready would take
every ticket route out for it (NFR-12). The next start refuses the file (fail closed).
"""

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel

from vibesoar_api.config_runtime import get_runtime
from vibesoar_api.config_runtime.scope import degraded
from vibesoar_api.suppressions.settings import readiness_checks as suppression_checks
from vibesoar_connector_sdk.ca_bundle import connector_ca_readiness

router = APIRouter(tags=["health"])


class HealthStatus(BaseModel):
    status: str
    checks: dict[str, str] = {}


def connector_checks() -> dict[str, str]:
    """``{"connectors": ...}`` while a content runtime runs in this process, else empty."""
    from vibesoar_api.connector_runtime.activation import current

    runtime = current()
    if runtime is None or not runtime.started:
        return {}
    unavailable = runtime.unavailable()
    return {"connectors": ",".join(unavailable) if unavailable else "ok"}


def connector_ca_checks() -> tuple[dict[str, str], bool]:
    """``{"connectorCa": ...}`` (empty without a CA file) and whether the file is refused."""
    readiness = connector_ca_readiness()
    if readiness.refusal is not None:
        return {"connectorCa": f"refused:{readiness.refusal.value}"}, True
    if readiness.fingerprints:
        return {"connectorCa": ",".join(readiness.fingerprints)}, False
    return {}, False


@router.get("/healthz")
async def healthz() -> HealthStatus:
    return HealthStatus(status="ok")


@router.get("/readyz")
async def readyz(request: Request, response: Response) -> HealthStatus:
    ca, ca_refused = connector_ca_checks()
    connectors = {**connector_checks(), **suppression_checks(), **ca}
    fine = "degraded" if ca_refused else "ok"
    runtime = get_runtime(request.app)
    if runtime is None:
        return HealthStatus(status=fine, checks=connectors)
    snapshot = runtime.snapshot()
    if not snapshot.available and not runtime.blocks_every_request(snapshot):
        return HealthStatus(
            status="degraded",
            checks={
                "config": "degraded",
                "configDegraded": ",".join(d.value for d in degraded(snapshot)),
                "policyVersion": snapshot.label,
                **connectors,
            },
        )
    if not snapshot.available:
        response.status_code = 503
        return HealthStatus(
            status="unready", checks={"config": snapshot.availability.value, **connectors}
        )
    return HealthStatus(
        status=fine, checks={"config": "ok", "policyVersion": snapshot.label, **connectors}
    )
