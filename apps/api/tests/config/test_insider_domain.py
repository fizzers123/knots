"""AN-021 (ADR 0029 IR8): the ``insider`` domain in the API.

- **Owner.** The DPO team ``dpo-ch`` through ``VIBESOAR_CONFIG_INSIDER_OWNER_GROUP``
  (ADR 0029 Q4): an owner approval by an ``approver`` of ``dpo-ch`` is accepted, one by an
  ``approver`` of ``insider-risk``, ``legal`` or ``ciso-office`` is refused (``no_rule``). A
  widening is never promoted without it; a narrowing needs only the two platform admins.
  The DPO reads the version and the impact report it approves (and nothing of another
  domain).
- **Version 1.** The first start activates the shipped baseline; nothing holds it, and
  ``vs-config adopt`` refuses the domain (the stricter choice: no source of before).
- **The 503 scope.** Every contract route of the tag ``insider_cases`` is mounted here as a
  stand-in on a path of its own (``STUB``), the mutating ones reading ``InsiderDep``, the
  reads not, and the real routes of AN-022 are called beside them, with a valid body and
  a case that does not exist: loaded, each answers by its own logic (never 503); without
  the version, the mutating ones answer 503 and the reads exactly as before. The two
  hold-release routes call ``insider_for_release`` (AN-024's real routes over a hold of an
  insider case: ``tests/legal_holds/test_release_insider_scope.py``). With an ``insider``
  version that cannot load, opening, starting, commenting, revealing, extending,
  collecting, referring, closing and releasing a hold over a case answer 503
  ``insider_config_unavailable`` after authentication; the case reads, a hold release over
  an incident alone, ``getTicket`` and ``/readyz`` (``insider`` degraded) stay 200.
"""

from collections.abc import AsyncIterator, Mapping
from contextlib import AbstractAsyncContextManager
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import activation, content, rules
from vibesoar_api.config.insider import (
    FAIL_CLOSED_ROUTE_IDS,
    HOLD_RELEASE_ROUTE_IDS,
    INSIDER_ROUTE_IDS,
    READ_ROUTE_IDS,
    InsiderDep,
    insider_for_release,
    insider_in_force,
)
from vibesoar_api.config.settings import ConfigApiSettings, owner_for
from vibesoar_api.config_runtime import get_runtime
from vibesoar_api.config_runtime.core.content import NoContent
from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.state import Availability, LoadedVersion, Snapshot
from vibesoar_api.config_runtime.scope import INSIDER_UNAVAILABLE, SCOPED
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.config import (
    AccessImpact,
    ConfigDomain,
    ConfigDomainId,
    ConfigProcessKind,
    ConfigVersionStatus,
    ImpactArea,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.fixtures import VALID
from vibesoar_contracts.routes import API_PREFIX, ROUTES, Route
from vibesoar_policy.config.compiler import compile_baseline as rbac_baseline
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.compiler import baseline_documents, compile_baseline

from .conftest import JUSTIFICATION, NOW, PROMOTION, Caller, Repo

INSIDER = ConfigDomainId.INSIDER
RBAC = rbac_baseline()
RBAC_LOADED = LoadedVersion(uuid4(), 1, RBAC.sha256(), RBAC, None)
INSIDER_V1 = compile_baseline()
INSIDER_LOADED = LoadedVersion(uuid4(), 1, INSIDER_V1.sha256(), INSIDER_V1, None, INSIDER)
READY = Snapshot(Availability.READY, RBAC_LOADED)
LOADED = Snapshot(Availability.READY, RBAC_LOADED, None, (INSIDER_LOADED,))
WITHOUT = Snapshot(Availability.UNAVAILABLE, RBAC_LOADED, None, (), (INSIDER,))
"""RBAC loaded; ``insider`` activated with nothing loadable (G16)."""
INSIDER_ROUTES = tuple(r for r in ROUTES if r.operation_id in INSIDER_ROUTE_IDS)
HOLD_RELEASES = tuple(r for r in ROUTES if r.operation_id in HOLD_RELEASE_ROUTE_IDS)
RELEASE_STUB = "/__an021_release_stub"
STUB = "/__an021_case_stub"
MUTATING = frozenset(
    {
        "openInsiderCase",
        "startInsiderCaseInvestigation",
        "addInsiderCaseComment",
        "requestSubjectReveal",
        "decideSubjectReveal",
        "requestInsiderExtension",
        "extendInsiderCase",
        "requestCollection",
        "decideCollection",
        "referInsiderCase",
        "closeInsiderCase",
        "requestInsiderStartApproval",
        "decideInsiderStartApproval",
        "raiseInsiderCaseClassification",
    }
)
"""Every mutating insider route, with Legal's approval before a whistleblowing case leaves
open (AN-044) and the raise of a case's classification, which fails closed like every
other write (AN-054)."""


def _approver(user_id: str, group: str) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset({Role.APPROVER, Role.EMPLOYEE}),
        group_ids=frozenset({group}),
        max_classification=Classification.CONFIDENTIAL,
    )


DPO_CH = _approver("nmarti", "dpo-ch")
OTHERS = {
    "insider-risk": _approver("irt-approver", "insider-risk"),
    "legal": _approver("legal-approver", "legal"),
    "ciso-office": _approver("ciso-approver", "ciso-office"),
}
LONGER_REVIEW = (
    (b"  periodDays: 30\n", b"  periodDays: 45\n"),
    (b"  maxExtensionDays: 30\n", b"  maxExtensionDays: 45\n"),
)
"""A widening: a longer review period and extension (ADR 0029 IR8: "a longer period")."""
SHORTER_RETENTION = ((b"  noFindingDays: 30\n", b"  noFindingDays: 21\n"),)
"""A narrowing: a case without a finding is deleted sooner."""


def test_the_dpo_team_owns_insider_through_its_own_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The configuration's owner team keeps every other domain."""
    settings = ConfigApiSettings()
    owner = owner_for(settings, INSIDER)
    assert (owner.group, owner.role) == ("dpo-ch", Role.APPROVER)
    assert settings.insider_owner_group == "dpo-ch"
    assert rules.owner_approver(DPO_CH, owner.group, owner.role)
    for group, principal in OTHERS.items():
        assert not rules.owner_approver(principal, owner.group, owner.role), group
    assert owner_for(settings, ConfigDomainId.PRIVACY).group == "ciso-office"
    monkeypatch.setenv("VIBESOAR_CONFIG_INSIDER_OWNER_GROUP", "dpo-group")
    assert owner_for(ConfigApiSettings(), INSIDER).group == "dpo-group"


def test_the_fail_closed_routes_are_every_mutating_insider_route() -> None:
    """The file download is a read like the evidence, kept through an outage of the
    domain (AN-061)."""
    assert SCOPED[INSIDER] == INSIDER_UNAVAILABLE == "insider_config_unavailable"
    assert FAIL_CLOSED_ROUTE_IDS == MUTATING
    assert (
        frozenset(
            {
                "getInsiderCase",
                "getInsiderCaseStub",
                "getCaseSubject",
                "listInsiderCaseActivity",
                "getInsiderCaseEvidence",
                "downloadInsiderCaseFile",
            }
        )
        == READ_ROUTE_IDS
    )
    assert all(r.full_path.startswith(f"{API_PREFIX}/insider-cases") for r in INSIDER_ROUTES)
    assert all(r.method == "GET" for r in INSIDER_ROUTES if r.operation_id in READ_ROUTE_IDS)
    assert all(503 in r.all_errors for r in HOLD_RELEASES)
    assert "getTicket" not in INSIDER_ROUTE_IDS


def test_nothing_decides_without_a_loaded_version() -> None:
    """No source of before: neither an unloadable version nor no version at all decides."""
    for snapshot in (READY, WITHOUT):
        with activate(snapshot), pytest.raises(ApiError) as refused:
            insider_in_force()
        assert refused.value.status == 503
        assert refused.value.details == {"reason": INSIDER_UNAVAILABLE, "domain": "insider"}
        with activate(snapshot):
            assert insider_for_release(covers_insider_case=False) is None
    with activate(LOADED):
        assert insider_in_force() is INSIDER_V1
        assert insider_for_release(covers_insider_case=True) is INSIDER_V1


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database for the fixed loader")


class FixedLoader(ConfigLoader):
    def __init__(self) -> None:
        super().__init__(
            sessions=_no_database,
            kind=ConfigProcessKind.API,
            settings=ConfigRuntimeSettings(),
            content=NoContent(),
            instance="api:an021:1",
            others=(),
        )
        self.current = READY

    def snapshot(self) -> Snapshot:
        return self.current

    def own_snapshot(self) -> Snapshot:
        return READY


async def _mutating(insider: InsiderDep) -> dict[str, int]:
    """What AN-022's mutating handlers start with: the version in force."""
    return {"legalEntities": len(insider.guardrails.legal_entities)}


async def _read() -> dict[str, str]:
    """A read of an existing case never reads the domain."""
    return {"read": "ok"}


async def _release(insider: int = 0) -> dict[str, bool]:
    """AN-024's release: the domain only for a hold over an insider case."""
    found: CompiledInsider | None = insider_for_release(covers_insider_case=insider == 1)
    return {"insiderVersion": found is not None}


@pytest.fixture
def loader(app: FastAPI) -> FixedLoader:
    """The stand-ins get paths of their own: AN-022 serves the real routes on the contract
    paths, and AN-024 the real release routes (registered first), so the stand-in for
    "what the release calls" has its own path too. AN-022 wires ``insider_for_release``
    into the real routes."""
    for route in INSIDER_ROUTES:
        handler = _mutating if route.operation_id in FAIL_CLOSED_ROUTE_IDS else _read
        app.add_api_route(STUB + route.full_path, handler, methods=[route.method])
    for route in HOLD_RELEASES:
        app.add_api_route(RELEASE_STUB + route.full_path, _release, methods=[route.method])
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
    for name in ("extensionId", "revealId", "collectionId"):
        path = path.replace("{" + name + "}", str(uuid4()))
    return path.replace("{ticketId}", "SEC-ITP-48401").replace("{legalHoldId}", "LH-2026-019")


async def _call(root: httpx.AsyncClient, method: str, path: str) -> httpx.Response:
    return await root.request(method, _path(path))


async def _real(root: httpx.AsyncClient, route: Route) -> httpx.Response:
    """The real route (AN-022), with a valid body, for a case that does not exist."""
    examples = (
        next((v for k, v in VALID.items() if k is route.body), None)
        if route.body is not None
        else None
    )
    if examples:
        return await root.request(route.method, _path(route.full_path), json=examples[0])
    return await root.request(route.method, _path(route.full_path))


async def test_an_unloadable_version_refuses_opening_and_keeps_case_reads(
    loader: FixedLoader, root: httpx.AsyncClient, client: httpx.AsyncClient, caller: Caller
) -> None:
    """Without a loadable version the mutating routes answer 503; the reads answer exactly
    as with the version loaded, and ``getTicket`` and the list outside the domain answer."""
    caller.use("lmeier")
    created = await client.post(
        "/tickets",
        json={
            "type": "incident",
            "title": "USB copy of a client list (AN-021 test)",
            "priority": "high",
            "assignmentGroupId": "soc-l1",
        },
    )
    assert created.status_code == 201, created.text
    ticket_id = created.json()["id"]
    loader.current = LOADED
    for route in INSIDER_ROUTES:
        served = await _call(root, route.method, STUB + route.full_path)
        assert served.status_code == 200, (route.operation_id, served.text)
    loaded: dict[str, int] = {}
    for route in INSIDER_ROUTES:
        real = await _real(root, route)
        assert real.status_code != 503, (route.operation_id, real.text)
        loaded[route.operation_id] = real.status_code
    for route in HOLD_RELEASES:
        served = await root.request(
            route.method, RELEASE_STUB + _path(route.full_path) + "?insider=1"
        )
        assert served.json() == {"insiderVersion": True}, route.operation_id

    loader.current = WITHOUT
    for route in INSIDER_ROUTES:
        real = await _real(root, route)
        if route.operation_id in FAIL_CLOSED_ROUTE_IDS:
            assert real.status_code == 503, (route.operation_id, real.text)
            assert real.json()["details"] == {"reason": INSIDER_UNAVAILABLE, "domain": "insider"}
        else:
            assert real.status_code == loaded[route.operation_id], (route.operation_id, real.text)
    for route in INSIDER_ROUTES:
        answered = await _call(root, route.method, STUB + route.full_path)
        if route.operation_id in FAIL_CLOSED_ROUTE_IDS:
            assert answered.status_code == 503, (route.operation_id, answered.text)
            assert answered.json()["details"] == {
                "reason": INSIDER_UNAVAILABLE,
                "domain": "insider",
            }
        else:
            assert answered.status_code == 200, (route.operation_id, answered.text)
    for route in HOLD_RELEASES:
        over_case = await root.request(
            route.method, RELEASE_STUB + _path(route.full_path) + "?insider=1"
        )
        assert over_case.status_code == 503, (route.operation_id, over_case.text)
        assert over_case.json()["details"]["reason"] == INSIDER_UNAVAILABLE
        over_incident = await _call(root, route.method, RELEASE_STUB + route.full_path)
        assert over_incident.status_code == 200, (route.operation_id, over_incident.text)
        assert over_incident.json() == {"insiderVersion": False}
    read = await client.get(f"/tickets/{ticket_id}")
    assert read.status_code == 200, read.text
    assert (await client.get("/tickets")).status_code == 200
    ready = await root.get("/readyz")
    assert ready.status_code == 200, ready.text
    assert (ready.json()["status"], ready.json()["checks"]["configDegraded"]) == (
        "degraded",
        "insider",
    )
    assert (await root.get("/healthz")).status_code == 200


async def test_without_any_version_opening_fails_closed(
    loader: FixedLoader, root: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("lmeier")
    [open_case] = [r for r in INSIDER_ROUTES if r.operation_id == "openInsiderCase"]
    for path in (STUB + open_case.full_path, open_case.full_path):
        refused = await _call(root, open_case.method, path)
        assert refused.status_code == 503, refused.text
        assert refused.json()["details"]["reason"] == INSIDER_UNAVAILABLE
    assert (await root.get("/readyz")).status_code == 200


async def test_an_anonymous_caller_learns_nothing_of_the_domain(
    loader: FixedLoader, app: FastAPI, root: httpx.AsyncClient
) -> None:
    loader.current = WITHOUT
    del app.dependency_overrides[get_principal]
    [open_case] = [r for r in INSIDER_ROUTES if r.operation_id == "openInsiderCase"]
    assert (await _call(root, open_case.method, STUB + open_case.full_path)).status_code == 401
    assert (await _call(root, open_case.method, open_case.full_path)).status_code == 401


async def test_the_first_start_activates_the_shipped_baseline(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    listed = await client.get("/config/domains")
    assert listed.status_code == 200, listed.text
    domains = {d.domain: d for d in (ConfigDomain.model_validate(x) for x in listed.json())}
    found = domains[INSIDER]
    assert found.prod is not None
    assert (found.prod.version, found.prod.status) == (1, ConfigVersionStatus.IN_PROD)
    assert await activation.ensure_baseline(session, NOW) == [], "idempotent"


async def test_insider_is_never_adopted(session: AsyncSession) -> None:
    """The stricter choice: nothing decided before the domain, and an adoption would skip
    the DPO team's approval and four-eyes; an installation's own values come as version 2."""
    assert INSIDER not in activation.ADOPTED_FROM
    with pytest.raises(activation.ActivationError) as refused:
        await activation.adopt(
            session,
            domain=INSIDER,
            files=content.DomainFiles(
                INSIDER,
                {f"config/insider/{n}.yaml": d for n, d in baseline_documents().items()},
            ),
            commit_sha="a" * 40,
            reason="AN-021 test",
            operator="os:operator",
            now=NOW,
        )
    assert refused.value.reason == "not_adoptable"


def _changed(edits: tuple[tuple[bytes, bytes], ...]) -> dict[str, bytes]:
    data = baseline_documents()["guardrails"]
    for old, new in edits:
        assert data.count(old) == 1, old
        data = data.replace(old, new, 1)
    return {"guardrails": data}


def _commit(repo: Repo, documents: Mapping[str, bytes], message: str) -> str:
    for name, data in documents.items():
        repo.write(f"config/insider/{name}.yaml", data)
    return repo.commit(message)


async def _version(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/insider/versions/{number}")
    assert found.status_code == 200, found.text
    version = found.json()["version"]
    assert isinstance(version, dict)
    return version


async def _impact(client: httpx.AsyncClient, number: int) -> dict[str, object]:
    found = await client.get(f"/config/insider/versions/{number}/impact")
    assert found.status_code == 200, found.text
    report = found.json()
    assert isinstance(report, dict)
    return report


async def _owner_approval(
    client: httpx.AsyncClient, number: int, hashes: tuple[object, object]
) -> httpx.Response:
    return await client.post(
        f"/config/insider/versions/{number}/approve-owner",
        json={
            "compiledSha256": hashes[0],
            "impactSha256": hashes[1],
            "note": "the DPO agrees: a longer review period, within the ceilings",
        },
    )


async def _promote(client: httpx.AsyncClient, number: int) -> httpx.Response:
    version = await _version(client, number)
    report = await _impact(client, number)
    return await client.post(
        f"/config/insider/versions/{number}/promote-prod",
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


async def _deploy(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, edits: tuple[tuple[bytes, bytes], ...]
) -> int:
    _commit(repo, baseline_documents(), "config/insider: version 1")
    _commit(repo, _changed(edits), "config/insider: a change")
    caller.use("admin1")
    synced = await client.post("/config/insider/sync")
    assert synced.status_code == 200, synced.text
    [registered] = synced.json()["registered"]
    number = int(registered["version"])
    assert registered["status"] == "validated", await _version(client, number)
    version = await _version(client, number)
    deployed = await client.post(
        f"/config/insider/versions/{number}/deploy-test",
        json={"commitSha": version["commitSha"], "justification": JUSTIFICATION, "note": "t"},
    )
    assert deployed.status_code == 200, deployed.text
    return number


async def test_a_widening_needs_an_approver_of_dpo_ch_and_no_other_team(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    """The DPO reads what they approve: the version and its impact report. An approver of
    insider-risk, legal or ciso-office is no owner (ADR 0029 Q4), and neither is sbrunner,
    the configuration's owner and an approver of ciso-office."""
    number = await _deploy(client, caller, repo, LONGER_REVIEW)

    caller.principal = DPO_CH
    version = await _version(client, number)
    report = await _impact(client, number)
    assert (report["wider"], report["narrower"]) == (True, False)
    impact = AccessImpact.model_validate(report)
    assert {line.area for line in impact.diff} == {ImpactArea.INSIDER_TIME_LIMIT}
    hashes = (version["compiledSha256"], report["reportSha256"])
    other_domain = await client.get("/config/privacy/versions")
    assert other_domain.status_code == 403, "the DPO team reads only the domain it owns"

    caller.use("admin2")
    refused = await _promote(client, number)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "owner_approval_missing"

    for group, principal in OTHERS.items():
        caller.principal = principal
        outsider = await _owner_approval(client, number, hashes)
        assert outsider.status_code == 403, (group, outsider.text)
        assert outsider.json()["details"]["reason"] == "no_rule", group
    caller.use("sbrunner")
    ciso = await _owner_approval(client, number, hashes)
    assert ciso.status_code == 403, ciso.text
    caller.use("admin2")
    still = await _promote(client, number)
    assert still.status_code == 409, still.text
    assert still.json()["details"]["reason"] == "owner_approval_missing"

    caller.principal = DPO_CH
    approved = await _owner_approval(client, number, hashes)
    assert approved.status_code == 200, approved.text

    caller.use("admin1")
    own = await _promote(client, number)
    assert own.status_code == 403, "the author never promotes"
    caller.use("admin2")
    promoted = await _promote(client, number)
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"


async def test_a_narrowing_needs_only_the_two_platform_admins(
    client: httpx.AsyncClient, caller: Caller, repo: Repo
) -> None:
    number = await _deploy(client, caller, repo, SHORTER_RETENTION)
    report = await _impact(client, number)
    assert (report["wider"], report["narrower"]) == (False, True)
    caller.use("admin2")
    promoted = await _promote(client, number)
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "in_prod"
