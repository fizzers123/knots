"""Access never widens (NB-017): a property test over every combination of the realm's
roles. A section of the page is in the answer exactly when the caller could read every
page it replaces; nobody but a platform admin gets the Connection; nobody gets a secret, a
secret reference or a slot value.

The expectations are written here from the pages the sections replace and asked of the
policy directly (``vibesoar_policy.engine.can``), not from the module under test."""

import json
from itertools import combinations, product
from pathlib import Path

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.capabilities.access import SECTION_ACTIONS, Reads
from vibesoar_contracts.enums import Role
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Resource, ResourceKind

from .conftest import Caller, make_principal

REALM = (
    Path(__file__).resolve().parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
)

OLD_PAGES: dict[str, tuple[tuple[Action, ResourceKind], ...]] = {
    "contract": ((Action.FLOW_READ, ResourceKind.FLOW),),
    "freshness": ((Action.FLOW_READ, ResourceKind.FLOW),),
    "pipeline": (
        (Action.CONNECTOR_READ, ResourceKind.CONNECTOR),
        (Action.FLOW_READ, ResourceKind.FLOW),
        (Action.LAYERS_READ, ResourceKind.LAYERS),
    ),
    "decide": ((Action.FLOW_READ, ResourceKind.FLOW),),
    "act": ((Action.CONNECTOR_READ, ResourceKind.CONNECTOR),),
}
"""The reads of the page each section replaced: ``contract`` and ``freshness`` today's
capabilities page (SM-021, flows), ``pipeline`` the Connectors, Flows and Layers pages,
``decide`` listDecisionPoints, ``act`` the connector's action pages."""
SOURCES_PAGE = (Action.SOURCE_STATS_READ, ResourceKind.SOURCE_STATS)
SECRET_MARKS = ("/api-token", "secretRef", "secret_ref", "Bearer ")
"""A slot maps to ``<source>/api-token`` (``wire.token_ref``): never in an answer."""


def realm_roles() -> list[Role]:
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    return [Role(r["name"]) for r in realm["roles"]["realm"]]


def combos() -> list[tuple[Role, ...]]:
    roles = realm_roles()
    return [c for n in range(len(roles) + 1) for c in combinations(roles, n)]


PENDING_REALM_ROLES: dict[Role, str] = {}
"""Contract roles the demo realm does not have yet, by the issue that adds them. The owning
issue removes its entries; the test fails if a pending role is in the realm or one is
missing. The case roles of ADR 0029 IR3 (AN-020) came with AN-026's realm users."""


def test_the_realm_has_the_roles_of_the_contract() -> None:
    assert not set(PENDING_REALM_ROLES) & set(realm_roles())
    assert set(realm_roles()) == set(Role) - set(PENDING_REALM_ROLES)
    assert len(combos()) == 2 ** len(set(Role) - set(PENDING_REALM_ROLES))


def _holds(roles: tuple[Role, ...], *needs: tuple[Action, ResourceKind]) -> bool:
    principal = make_principal("probe", *roles)
    return all(bool(can(principal, a, Resource(kind=k))) for a, k in needs)


def _no_secret(*responses: httpx.Response) -> None:
    for response in responses:
        for mark in SECRET_MARKS:
            assert mark not in response.text


async def test_no_section_wider_than_its_old_page(
    client: httpx.AsyncClient, caller: Caller, world: AsyncSession
) -> None:
    """In this realm every reader of the page holds every old page's read, so each
    section is present for some combination; the absent case is covered by the pure test
    below."""
    seen: dict[str, set[bool]] = {name: set() for name in OLD_PAGES}
    connections: set[bool] = set()
    for number, roles in enumerate(combos()):
        caller.principal = make_principal(f"combo{number}", *roles)
        page = await client.get("/capabilities/detection")
        listed = await client.get("/capabilities")
        connection = await client.get("/capabilities/detection/sources/sentinel/connection")
        _no_secret(page, listed, connection)

        admin = Role.PLATFORM_ADMIN in roles and _holds(
            roles, (Action.CAPABILITY_CONNECTION_READ, ResourceKind.NOTEBOOK_SOURCE)
        )
        assert connection.status_code == (200 if admin else 403), (roles, connection.text)
        connections.add(admin)
        assert Role.AUDITOR not in roles or Role.PLATFORM_ADMIN in roles or not admin

        if not _holds(roles, (Action.CAPABILITY_READ, ResourceKind.CAPABILITY)):
            assert page.status_code == 403, roles
            assert listed.status_code == 403, roles
            continue
        assert page.status_code == 200, (roles, page.text)
        assert listed.status_code == 200, (roles, listed.text)
        body = page.json()
        for name, needs in OLD_PAGES.items():
            expected = _holds(roles, *needs)
            assert (body.get(name) is not None) == expected, (roles, name)
            seen[name].add(expected)

        stats = _holds(roles, SOURCES_PAGE)
        connectors = _holds(roles, (Action.CONNECTOR_READ, ResourceKind.CONNECTOR))
        for card in (body.get("pipeline") or {}).get("bronze", []):
            for name in ("health", "lastItemAt", "lagSeconds"):
                assert stats or card.get(name) is None, (roles, card["sourceId"], name)
        for row in listed.json():
            if not (stats or connectors):
                assert row["degradedSourceIds"] == [], roles
            if not _holds(roles, (Action.FLOW_READ, ResourceKind.FLOW)):
                assert row.get("freshness") is None, roles
        summary = body["summary"]
        if not stats:
            assert summary["degradedSourceIds"] == [], roles
    for name, values in seen.items():
        assert True in values, name
    assert connections == {True, False}


async def test_people_of_the_demo(
    client: httpx.AsyncClient, caller: Caller, world: AsyncSession
) -> None:
    for who, status in (("admin1", 200), ("slead", 200), ("aweber", 200), ("rkeller", 403)):
        caller.use(who)
        response = await client.get("/capabilities/detection")
        assert response.status_code == status, (who, response.text)
    caller.use("aweber")
    page = (await client.get("/capabilities/detection")).json()
    assert page["pipeline"] is not None
    assert all(c.get("health") is None for c in page["pipeline"]["bronze"])
    assert (
        await client.get("/capabilities/detection/sources/sentinel/connection")
    ).status_code == 403
    caller.use("slead")
    page = (await client.get("/capabilities/detection")).json()
    assert any(c.get("health") is not None for c in page["pipeline"]["bronze"])
    assert (
        await client.get("/capabilities/detection/sources/sentinel/connection")
    ).status_code == 403


def test_a_section_needs_every_read_of_its_old_pages() -> None:
    """Every combination of the reads, also those this realm's roles never produce."""
    held = {
        Action.FLOW_READ: "flows",
        Action.CONNECTOR_READ: "connectors",
        Action.LAYERS_READ: "layers",
    }
    assert set(SECTION_ACTIONS) == set(OLD_PAGES)
    for name, needs in OLD_PAGES.items():
        assert {a for a, _ in needs} == set(SECTION_ACTIONS[name])
    for bits in product((False, True), repeat=7):
        reads = Reads(*bits)
        for name, needs in OLD_PAGES.items():
            expected = all(getattr(reads, held[a]) for a, _ in needs)
            assert reads.section(name) == expected, (bits, name)
