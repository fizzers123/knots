"""FT-093 (NFR-12, ADR 0017 amendment of 2026-11-14): a domain that cannot load fails
closed only for the routes that need it.

- ``sla``: ticket creation, a change of priority and the SLA policy list answer 503
  ``sla_config_unavailable``, and no work item is created without its SLA;
- ``compliance``: every reporting and compliance route answers 503
  ``compliance_config_unavailable`` (after authentication);
- every other route keeps working; ``/readyz`` stays 200 and names the domain degraded;
  ``/healthz`` stays up;
- RBAC, or a domain outside the scope, with nothing loadable still refuses every request.

The process's snapshot is set by the test (the loader's checks have their own tests in
``tests/config_runtime``); the requests run against the scratch database of this folder.
"""

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime import get_runtime
from vibesoar_api.config_runtime.core.content import NoContent
from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.state import (
    UNAVAILABLE,
    Availability,
    LoadedVersion,
    Snapshot,
)
from vibesoar_api.config_runtime.scope import (
    SCOPED,
    blocks_every_request,
    degraded,
    require_domain,
    unavailable_error,
)
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.tickets import sla
from vibesoar_contracts.config import ConfigDomainId, ConfigProcessKind
from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_db.models import Ticket
from vibesoar_policy.config.compiler import compile_baseline

from .conftest import Caller

BASE = compile_baseline()
RBAC_LOADED = LoadedVersion(uuid4(), 1, BASE.sha256(), BASE, None)
READY = Snapshot(Availability.READY, RBAC_LOADED)
D = ConfigDomainId


def without(*domains: ConfigDomainId) -> Snapshot:
    """RBAC loaded; ``domains`` activated with nothing loadable (G16)."""
    return Snapshot(Availability.UNAVAILABLE, RBAC_LOADED, None, (), domains)


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database for the fixed loader")


class FixedLoader(ConfigLoader):
    """The snapshot (all domains) and RBAC's own snapshot, as the test sets them."""

    def __init__(self, snapshot: Snapshot, rbac: Snapshot) -> None:
        super().__init__(
            sessions=_no_database,
            kind=ConfigProcessKind.API,
            settings=ConfigRuntimeSettings(),
            content=NoContent(),
            instance="api:ft093:1",
            others=(),
        )
        self.current = snapshot
        self.rbac = rbac

    def snapshot(self) -> Snapshot:
        return self.current

    def own_snapshot(self) -> Snapshot:
        return self.rbac


class Process:
    def __init__(self, app: FastAPI) -> None:
        runtime = get_runtime(app)
        assert runtime is not None
        self.loader = FixedLoader(READY, READY)
        runtime.loader = self.loader
        runtime.resolved = True

    def set(self, snapshot: Snapshot, rbac: Snapshot = READY) -> None:
        self.loader.current = snapshot
        self.loader.rbac = rbac


@pytest.fixture
def process(app: FastAPI) -> Process:
    return Process(app)


@pytest.fixture
async def root(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


INCIDENT = {
    "type": "incident",
    "title": "Credential stealer on a laptop (FT-093 test)",
    "priority": "high",
    "assignmentGroupId": "soc-l1",
}


def _reason(response: httpx.Response) -> object:
    details = response.json()["details"]
    assert isinstance(details, dict)
    return details.get("reason")


async def _tickets(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(Ticket)) or 0)


async def _incident(client: httpx.AsyncClient) -> str:
    created = await client.post("/tickets", json=INCIDENT)
    assert created.status_code == 201, created.text
    ticket_id = created.json()["id"]
    assert isinstance(ticket_id, str)
    return ticket_id


def test_only_sla_compliance_privacy_insider_and_lint_are_scoped() -> None:
    """``privacy`` stops the breach routes only (AN-012), ``insider`` the mutating insider
    routes only (AN-021), ``lint`` content promotions only (AN-074)."""
    assert dict(SCOPED) == {
        D.SLA: "sla_config_unavailable",
        D.COMPLIANCE: "compliance_config_unavailable",
        D.PRIVACY: "privacy_config_unavailable",
        D.INSIDER: "insider_config_unavailable",
        D.LINT: "lint_config_unavailable",
    }


@pytest.mark.parametrize(
    ("snapshot", "rbac", "every"),
    [
        (READY, READY, False),
        (without(D.SLA), READY, False),
        (without(D.COMPLIANCE), READY, False),
        (without(D.SLA, D.COMPLIANCE), READY, False),
        (without(D.PRIVACY), READY, False),
        (without(D.SLA, D.COMPLIANCE, D.PRIVACY), READY, False),
        (without(D.PRIVACY), UNAVAILABLE, True),
        (without(D.PRIVACY, D.DETECTION), READY, True),
        (without(D.INSIDER), READY, False),
        (without(D.SLA, D.COMPLIANCE, D.PRIVACY, D.INSIDER), READY, False),
        (without(D.INSIDER), UNAVAILABLE, True),
        (without(D.INSIDER, D.RESPONSE), READY, True),
        (without(D.LINT), READY, False),
        (without(D.LINT), UNAVAILABLE, True),
        (without(D.LINT, D.CONNECTORS), READY, True),
        (without(D.SLA), UNAVAILABLE, True),
        (without(D.SLA), None, True),
        (UNAVAILABLE, UNAVAILABLE, True),
        (without(D.DETECTION), READY, True),
        (without(D.CONNECTORS), READY, True),
        (without(D.RESPONSE), READY, True),
        (without(D.SLA, D.RESPONSE), READY, True),
        (Snapshot(Availability.UNAVAILABLE, RBAC_LOADED), READY, True),
    ],
)
def test_what_refuses_every_request(snapshot: Snapshot, rbac: Snapshot | None, every: bool) -> None:
    """An unavailable RBAC refuses every request even when only a scoped domain is missing
    from the snapshot: RBAC itself has nothing loadable then."""
    assert blocks_every_request(snapshot, rbac) is every


def test_degraded_names_the_scoped_domains_only() -> None:
    assert degraded(without(D.COMPLIANCE, D.SLA)) == (D.SLA, D.COMPLIANCE)
    assert degraded(without(D.PRIVACY, D.SLA)) == (D.SLA, D.PRIVACY)
    assert degraded(without(D.INSIDER, D.COMPLIANCE)) == (D.COMPLIANCE, D.INSIDER)
    assert degraded(without(D.LINT, D.SLA)) == (D.SLA, D.LINT)
    assert degraded(without(D.DETECTION)) == ()


def test_require_domain_outside_a_request_refuses_nothing() -> None:
    require_domain(D.SLA)
    with activate(READY):
        require_domain(D.SLA)
    with activate(without(D.SLA)):
        require_domain(D.COMPLIANCE)
        with pytest.raises(ApiError) as refused:
            require_domain(D.SLA)
    assert refused.value.status == 503
    assert refused.value.details == {"reason": "sla_config_unavailable", "domain": "sla"}
    assert unavailable_error(D.COMPLIANCE).details == {
        "reason": "compliance_config_unavailable",
        "domain": "compliance",
    }


async def test_every_caller_of_select_policy_is_refused(session: AsyncSession) -> None:
    """The portal and every module that creates a work item plan its clocks here."""
    with activate(without(D.SLA)):
        with pytest.raises(ApiError) as refused:
            await sla.select_policy(session, TicketType.SERVICE_REQUEST, Priority.MEDIUM)
        assert _api_reason(refused.value) == "sla_config_unavailable"
        with pytest.raises(ApiError) as listed:
            sla.policies_in_force()
        assert _api_reason(listed.value) == "sla_config_unavailable"
    with activate(without(D.COMPLIANCE)):
        assert await sla.select_policy(session, TicketType.SERVICE_REQUEST, Priority.MEDIUM) is None


def _api_reason(error: ApiError) -> object:
    return error.details.get("reason")


async def test_without_sla_no_work_item_is_created(
    process: Process, client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("lmeier")
    before = await _tickets(session)
    process.set(without(D.SLA))
    refused = await client.post("/tickets", json=INCIDENT)
    assert refused.status_code == 503, refused.text
    assert _reason(refused) == "sla_config_unavailable"
    assert refused.json()["details"]["domain"] == "sla"
    assert await _tickets(session) == before, "a ticket is never created without an SLA"


async def test_without_sla_a_change_of_priority_is_refused_and_reads_keep_working(
    process: Process, client: httpx.AsyncClient, caller: Caller
) -> None:
    """Routes outside the domain answer: the ticket, its title, the list."""
    caller.use("lmeier")
    ticket_id = await _incident(client)
    process.set(without(D.SLA))
    refused = await client.patch(f"/tickets/{ticket_id}", json={"priority": "critical"})
    assert refused.status_code == 503, refused.text
    assert _reason(refused) == "sla_config_unavailable"
    read = await client.get(f"/tickets/{ticket_id}")
    assert read.status_code == 200, read.text
    assert read.json()["priority"] == "high"
    renamed = await client.patch(f"/tickets/{ticket_id}", json={"title": "Renamed (FT-093)"})
    assert renamed.status_code == 200, renamed.text
    listed = await client.get("/tickets")
    assert listed.status_code == 200, listed.text


async def test_without_sla_the_policy_list_is_refused(
    process: Process, client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("lmeier")
    assert (await client.get("/sla-policies")).status_code == 200
    process.set(without(D.SLA))
    refused = await client.get("/sla-policies")
    assert refused.status_code == 503, refused.text
    assert _reason(refused) == "sla_config_unavailable"


COMPLIANCE_READS = ("/compliance/frameworks", "/reporting/regimes", "/reporting/deadlines")


@pytest.mark.parametrize("path", COMPLIANCE_READS)
async def test_without_compliance_its_routes_are_refused(
    process: Process, client: httpx.AsyncClient, caller: Caller, path: str
) -> None:
    caller.use("lmeier")
    assert (await client.get(path)).status_code == 200
    process.set(without(D.COMPLIANCE))
    refused = await client.get(path)
    assert refused.status_code == 503, refused.text
    assert _reason(refused) == "compliance_config_unavailable"
    assert refused.json()["details"]["domain"] == "compliance"


async def test_without_compliance_a_work_item_still_gets_created_but_not_its_obligations(
    process: Process, client: httpx.AsyncClient, caller: Caller
) -> None:
    """Creating the work item is outside the domain, so it answers."""
    caller.use("lmeier")
    process.set(without(D.COMPLIANCE))
    ticket_id = await _incident(client)
    obligations = await client.get(f"/tickets/{ticket_id}/reporting")
    assert obligations.status_code == 503, obligations.text
    assert _reason(obligations) == "compliance_config_unavailable"
    assessed = await client.put(
        f"/tickets/{ticket_id}/reporting/finma/assessment",
        json={"applies": True, "rationale": "FT-093 test: refused before anything is read"},
    )
    assert assessed.status_code == 503, assessed.text
    assert _reason(assessed) == "compliance_config_unavailable"


async def test_an_anonymous_caller_learns_nothing_of_the_domain(
    process: Process, app: FastAPI, client: httpx.AsyncClient
) -> None:
    process.set(without(D.COMPLIANCE))
    del app.dependency_overrides[get_principal]
    refused = await client.get("/reporting/regimes")
    assert refused.status_code == 401, refused.text


async def test_readyz_names_the_degraded_domains_and_healthz_stays_up(
    process: Process, root: httpx.AsyncClient
) -> None:
    process.set(without(D.SLA, D.COMPLIANCE))
    ready = await root.get("/readyz")
    assert ready.status_code == 200, ready.text
    body = ready.json()
    assert body["status"] == "degraded"
    checks = body["checks"]
    assert (checks["config"], checks["configDegraded"], checks["policyVersion"]) == (
        "degraded",
        "sla,compliance",
        "rbac:1",
    )
    assert (await root.get("/healthz")).status_code == 200


async def test_without_rbac_every_request_is_refused_as_before(
    process: Process, client: httpx.AsyncClient, root: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("lmeier")
    process.set(without(D.SLA), rbac=UNAVAILABLE)
    refused = await client.get("/tickets")
    assert refused.status_code == 503
    assert refused.json()["details"] == {"reason": "config_unavailable"}
    assert (await root.get("/readyz")).status_code == 503
    assert (await root.get("/healthz")).status_code == 200


@pytest.mark.parametrize("domain", [D.CONNECTORS, D.DETECTION, D.RESPONSE])
async def test_an_unscoped_domain_still_refuses_every_request(
    process: Process,
    client: httpx.AsyncClient,
    root: httpx.AsyncClient,
    caller: Caller,
    domain: ConfigDomainId,
) -> None:
    caller.use("lmeier")
    process.set(without(D.SLA, domain))
    refused = await client.get("/tickets")
    assert refused.status_code == 503
    assert refused.json()["details"] == {"reason": "config_unavailable"}
    ready = await root.get("/readyz")
    assert ready.status_code == 503
    assert ready.json()["checks"]["config"] == "config_unavailable"
