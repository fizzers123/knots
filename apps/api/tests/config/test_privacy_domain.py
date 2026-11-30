"""AN-012 (ADR 0028 PD6): the ``privacy`` domain in the API.

- **Owner.** ``ciso-office`` through ``VIBESOAR_CONFIG_OWNER_GROUP`` (ADR 0028 Q6): a change
  without its approval is never promoted, and an ``approver`` of ``dpo-ch`` is refused as
  owner. Every change needs it, a narrowing too.
- **Version 1.** The first start activates the shipped baseline; nothing holds it, and
  ``vs-config adopt`` refuses the domain (no source of before to be equivalent to).
- **The 503 scope.** Every contract route of the tag ``breaches`` (AN-013's handlers, each
  reading ``PrivacyDep`` first) answers 503 ``privacy_config_unavailable`` after
  authentication when the ``privacy`` version cannot load, ``getTicket`` stays 200 and
  ``/readyz`` stays 200 with ``privacy`` degraded. With the version loaded, none answers
  503.
"""

from collections.abc import AsyncIterator, Mapping
from contextlib import AbstractAsyncContextManager
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import activation, content, rules
from vibesoar_api.config.privacy import BREACH_ROUTE_IDS, privacy_in_force
from vibesoar_api.config.settings import ConfigApiSettings, owner_for
from vibesoar_api.config_runtime import get_runtime
from vibesoar_api.config_runtime.core.content import NoContent
from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.state import Availability, LoadedVersion, Snapshot
from vibesoar_api.config_runtime.scope import PRIVACY_UNAVAILABLE, SCOPED
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_compliance.privacy.compiler import baseline_documents, compile_baseline
from vibesoar_contracts.config import (
    AccessImpact,
    ConfigDomain,
    ConfigDomainId,
    ConfigProcessKind,
    ConfigVersionStatus,
    ImpactArea,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.routes import API_PREFIX, ROUTES
from vibesoar_policy.config.compiler import compile_baseline as rbac_baseline

from .conftest import JUSTIFICATION, NOW, PROMOTION, Caller, Repo

PRIVACY = ConfigDomainId.PRIVACY
RBAC = rbac_baseline()
RBAC_LOADED = LoadedVersion(uuid4(), 1, RBAC.sha256(), RBAC, None)
PRIVACY_V1 = compile_baseline()
PRIVACY_LOADED = LoadedVersion(uuid4(), 1, PRIVACY_V1.sha256(), PRIVACY_V1, None, PRIVACY)
READY = Snapshot(Availability.READY, RBAC_LOADED)
LOADED = Snapshot(Availability.READY, RBAC_LOADED, None, (PRIVACY_LOADED,))
WITHOUT = Snapshot(Availability.UNAVAILABLE, RBAC_LOADED, None, (), (PRIVACY,))
"""RBAC loaded; ``privacy`` activated with nothing loadable (G16)."""
BREACH_ROUTES = tuple(r for r in ROUTES if r.operation_id in BREACH_ROUTE_IDS)
DPO_CH = Principal(
    user_id="dpo1",
    display_name="Dpo1",
    roles=frozenset({Role.APPROVER, Role.EMPLOYEE}),
    group_ids=frozenset({"dpo-ch"}),
    max_classification=Classification.CONFIDENTIAL,
)
RAISE_FLOOR = (b"      severity: medium\n", b"      severity: high\n")
"""A narrowing: the floor of credentials and the sensitive categories raised to ``high``."""


def test_the_ciso_office_owns_privacy_through_the_configurations_owner() -> None:
    settings = ConfigApiSettings()
    owner = owner_for(settings, PRIVACY)
    assert (owner.group, owner.role) == (settings.owner_group, Role.APPROVER)
    assert settings.owner_group == "ciso-office"
    ciso = Principal(
        user_id="sbrunner",
        display_name="S. Brunner",
        roles=frozenset({Role.APPROVER}),
        group_ids=frozenset({"ciso-office"}),
    )
    assert rules.owner_approver(ciso, owner.group, owner.role)
    assert not rules.owner_approver(DPO_CH, owner.group, owner.role), "no DPO veto, no DPO owner"


def test_the_breach_routes_are_the_contracts_and_scoped_with_privacy() -> None:
    """19 routes, with the two discovery routes of AN-060 and the delay reason of AN-081."""
    assert SCOPED[PRIVACY] == PRIVACY_UNAVAILABLE == "privacy_config_unavailable"
    assert {"createBreach", "getBreachAssessment", "exportBreachRegister"} <= BREACH_ROUTE_IDS
    assert len(BREACH_ROUTE_IDS) == 19
    assert all(r.full_path.startswith(f"{API_PREFIX}/breaches") for r in BREACH_ROUTES)
    assert all(503 in r.all_errors for r in BREACH_ROUTES)
    assert "getTicket" not in BREACH_ROUTE_IDS


def test_nothing_decides_without_a_loaded_version() -> None:
    """No source of before: neither an unloadable version nor no version at all decides."""
    for snapshot in (READY, WITHOUT):
        with activate(snapshot), pytest.raises(ApiError) as refused:
            privacy_in_force()
        assert refused.value.status == 503
        assert refused.value.details == {"reason": PRIVACY_UNAVAILABLE, "domain": "privacy"}
    with activate(LOADED):
        assert privacy_in_force() is PRIVACY_V1


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database for the fixed loader")


class FixedLoader(ConfigLoader):
    def __init__(self) -> None:
        super().__init__(
            sessions=_no_database,
            kind=ConfigProcessKind.API,
            settings=ConfigRuntimeSettings(),
            content=NoContent(),
            instance="api:an012:1",
            others=(),
        )
        self.current = READY

    def snapshot(self) -> Snapshot:
        return self.current

    def own_snapshot(self) -> Snapshot:
        return READY


@pytest.fixture
def loader(app: FastAPI) -> FixedLoader:
    runtime = get_runtime(app)
    assert runtime is not None
    fixed = FixedLoader()
    runtime.loader = fixed
    runtime.resolved = True
    return fixed


@pytest.fixture
async def root(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


def _path(path: str) -> str:
    return (
        path.replace("{ticketId}", "SEC-PDB-48301")
        .replace("{draftId}", str(uuid4()))
        .replace("{noticeId}", str(uuid4()))
    )


async def _call(root: httpx.AsyncClient, method: str, path: str) -> httpx.Response:
    return await root.request(method, _path(path))


async def test_an_unloadable_version_stops_every_breach_route_and_tickets_answer(
    loader: FixedLoader, root: httpx.AsyncClient, client: httpx.AsyncClient, caller: Caller
) -> None:
    """Every breach route answers 503 without a loadable version; ``getTicket`` and the
    other ticket routes answer."""
    caller.use("lmeier")
    created = await client.post(
        "/tickets",
        json={
            "type": "incident",
            "title": "Credential stealer with mailbox access (AN-012 test)",
            "priority": "high",
            "assignmentGroupId": "soc-l1",
        },
    )
    assert created.status_code == 201, created.text
    ticket_id = created.json()["id"]
    loader.current = LOADED
    for route in BREACH_ROUTES:
        served = await _call(root, route.method, route.full_path)
        assert served.status_code != 503, (route.operation_id, served.text)
    loader.current = WITHOUT
    for route in BREACH_ROUTES:
        refused = await _call(root, route.method, route.full_path)
        assert refused.status_code == 503, (route.operation_id, refused.text)
        assert refused.json()["details"] == {"reason": PRIVACY_UNAVAILABLE, "domain": "privacy"}
    read = await client.get(f"/tickets/{ticket_id}")
    assert read.status_code == 200, read.text
    assert (await client.get("/tickets")).status_code == 200
    ready = await root.get("/readyz")
    assert ready.status_code == 200, ready.text
    assert (ready.json()["status"], ready.json()["checks"]["configDegraded"]) == (
        "degraded",
        "privacy",
    )
    assert (await root.get("/healthz")).status_code == 200


async def test_without_any_version_the_breach_routes_fail_closed(
    loader: FixedLoader, root: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("lmeier")
    create = next(r for r in BREACH_ROUTES if r.operation_id == "createBreach")
    refused = await _call(root, create.method, create.full_path)
    assert refused.status_code == 503, refused.text
    assert refused.json()["details"]["reason"] == PRIVACY_UNAVAILABLE
    assert (await root.get("/readyz")).status_code == 200


async def test_an_anonymous_caller_learns_nothing_of_the_domain(
    loader: FixedLoader, app: FastAPI, root: httpx.AsyncClient
) -> None:
    loader.current = WITHOUT
    del app.dependency_overrides[get_principal]
    create = next(r for r in BREACH_ROUTES if r.operation_id == "createBreach")
    assert (await _call(root, create.method, create.full_path)).status_code == 401


async def test_the_first_start_activates_the_shipped_baseline(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    listed = await client.get("/config/domains")
    assert listed.status_code == 200, listed.text
    domains = {d.domain: d for d in (ConfigDomain.model_validate(x) for x in listed.json())}
    found = domains[PRIVACY]
    assert found.prod is not None
    assert (found.prod.version, found.prod.status) == (1, ConfigVersionStatus.IN_PROD)
    assert await activation.ensure_baseline(session, NOW) == [], "idempotent"


async def test_privacy_is_never_adopted(session: AsyncSession) -> None:
    """Nothing decided before the domain, so there is nothing to be equivalent to: an
    installation's own controllers arrive as version 2, with the owner's approval."""
    assert PRIVACY not in activation.ADOPTED_FROM
    with pytest.raises(activation.ActivationError) as refused:
        await activation.adopt(
            session,
            domain=PRIVACY,
            files=content.DomainFiles(
                PRIVACY,
                {f"config/privacy/{n}.yaml": d for n, d in baseline_documents().items()},
            ),
            commit_sha="a" * 40,
            reason="AN-012 test",
            operator="os:operator",
            now=NOW,
        )
    assert refused.value.reason == "not_adoptable"


def _commit(repo: Repo, documents: Mapping[str, bytes], message: str) -> str:
    for name, data in documents.items():
        repo.write(f"config/privacy/{name}.yaml", data)
    return repo.commit(message)


async def _version(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/privacy/versions/{number}")
    assert found.status_code == 200, found.text
    version = found.json()["version"]
    assert isinstance(version, dict)
    return version


async def _impact(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/privacy/versions/{number}/impact")
    assert found.status_code == 200, found.text
    report = found.json()
    assert isinstance(report, dict)
    return report


async def _owner_approval(
    client: httpx.AsyncClient, number: int, hashes: tuple[object, object]
) -> httpx.Response:
    """``hashes``: the compiled and impact hashes the approver reviewed (read by an admin
    here: a DPO outside the owner team has no right to read the version either)."""
    return await client.post(
        f"/config/privacy/versions/{number}/approve-owner",
        json={
            "compiledSha256": hashes[0],
            "impactSha256": hashes[1],
            "note": "the CISO office agrees: a higher floor for credentials",
        },
    )


async def _promote(client: httpx.AsyncClient, number: int) -> httpx.Response:
    version = await _version(client, number)
    report = await _impact(client, number)
    return await client.post(
        f"/config/privacy/versions/{number}/promote-prod",
        json={
            "commitSha": version["commitSha"],
            "compiledSha256": version["compiledSha256"],
            "impactSha256": report["reportSha256"],
            "reviewedShadowEvaluationIds": [],
            "justification": PROMOTION,
            "restorePrevious": "allowed",
            "note": "reviewed the diff",
        },
    )


async def test_a_change_needs_the_ciso_office_and_never_a_dpo_as_owner(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    """A narrowing still needs the owner: every change of this domain does. A DPO of
    dpo-ch is no owner of the method (ADR 0028 Q6)."""
    shipped = baseline_documents()
    _commit(repo, shipped, "config/privacy: version 1")
    changed = {"breach": shipped["breach"].replace(*RAISE_FLOOR, 1)}
    _commit(repo, changed, "config/privacy: credentials at least high")
    caller.use("admin1")
    synced = await client.post("/config/privacy/sync")
    assert synced.status_code == 200, synced.text
    [registered] = synced.json()["registered"]
    number = int(registered["version"])
    assert registered["status"] == "validated", await _version(client, number)
    version = await _version(client, number)
    deployed = await client.post(
        f"/config/privacy/versions/{number}/deploy-test",
        json={"commitSha": version["commitSha"], "justification": JUSTIFICATION, "note": "t"},
    )
    assert deployed.status_code == 200, deployed.text
    report = await _impact(client, number)
    assert (report["wider"], report["narrower"]) == (False, True)
    impact = AccessImpact.model_validate(report)
    hashes = (version["compiledSha256"], report["reportSha256"])
    assert [line.area for line in impact.diff] == [ImpactArea.BREACH_RISK_METHOD]

    caller.use("admin2")
    refused = await _promote(client, number)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "owner_approval_missing"

    caller.principal = DPO_CH
    outsider = await _owner_approval(client, number, hashes)
    assert outsider.status_code == 403, outsider.text
    assert outsider.json()["details"]["reason"] == "no_rule"
    caller.use("admin2")
    still = await _promote(client, number)
    assert still.status_code == 409, still.text
    assert still.json()["details"]["reason"] == "owner_approval_missing"

    caller.use("sbrunner")
    approved = await _owner_approval(client, number, hashes)
    assert approved.status_code == 200, approved.text

    caller.use("admin1")
    own = await _promote(client, number)
    assert own.status_code == 403, "the author never promotes"
    caller.use("admin2")
    promoted = await _promote(client, number)
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"
