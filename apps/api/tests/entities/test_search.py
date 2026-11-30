"""Search across tickets and entities. Acceptance: never returns what the caller may not see."""

from typing import Protocol

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import ColumnElement, false

from vibesoar_api.entities import ClassificationVisibility, get_visibility_rule
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.platform import SearchResult
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_policy import CID_MASK

pytestmark = pytest.mark.usefixtures("demo")

WORKS = frozenset({"soc-l2", "network-security"})
"""The caller works the demo tickets' teams: search shows a ticket only when the ticket
read policy does (KN-033 KT-F1), classification and grants still apply on top."""


class UsePrincipal(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None: ...


@pytest.fixture(autouse=True)
def works_the_tickets(use_principal: UsePrincipal) -> None:
    use_principal(group_ids=WORKS)


HIDDEN_FROM_INTERNAL = {
    "SEC-INC-47702",
    "SEC-INC-48213",
    "share:srv-finance-payroll",
    "mail:msg-47702-statement",
}
"""A cid ticket, a confidential ticket, a confidential entity and a cid entity."""
PROBES = [
    "SEC",
    "INC",
    "47702",
    "48213",
    "client",
    "statement",
    "payroll",
    "Srv-Finance",
    "finance",
    "mail",
    "share",
    "LAPTOP",
    "credential",
    "%%",
    "__",
    "e:",
    "in",
]


async def search(client: httpx.AsyncClient, q: str, limit: int = 100) -> list[SearchResult]:
    response = await client.get(API_PREFIX + "/search", params={"q": q, "limit": limit})
    assert response.status_code == 200, response.text
    return [SearchResult.model_validate(item) for item in response.json()]


async def test_finds_rule_88(client: httpx.AsyncClient) -> None:
    results = await search(client, "#88")

    assert [(r.kind.value, r.id) for r in results] == [("entity", "firewall_rule:fw-zh-01-88")]
    assert results[0].subtitle == "firewall_rule"


async def test_finds_ticket_by_id_first(client: httpx.AsyncClient) -> None:
    results = await search(client, "fw-req-31402")

    assert results[0].kind.value == "ticket"
    assert results[0].id == "FW-REQ-31402"
    assert results[0].title == "Finance clients to Srv-Finance SMB"


async def test_finds_user_by_alias(client: httpx.AsyncClient) -> None:
    results = await search(client, "jmeier@corp")

    assert [r.id for r in results] == ["user:jmeier"]


async def test_exact_matches_come_first(client: httpx.AsyncClient) -> None:
    results = await search(client, "srv-finance")

    assert results[0].id == "zone:srv-finance"
    assert "firewall_rule:fw-zh-01-88" in {r.id for r in results}
    assert "FW-REQ-31402" in {r.id for r in results}


@pytest.mark.parametrize("q", PROBES)
async def test_never_returns_what_an_internal_caller_may_not_see(
    client: httpx.AsyncClient, q: str
) -> None:
    results = await search(client, q)

    assert not {r.id for r in results} & HIDDEN_FROM_INTERNAL


async def test_hidden_rows_do_not_take_result_slots(client: httpx.AsyncClient) -> None:
    results = await search(client, "in", limit=1)

    assert [r.id for r in results] == ["FW-REQ-31402"]


@pytest.mark.parametrize(
    ("classification", "visible"),
    [
        (Classification.CONFIDENTIAL, {"SEC-INC-48213", "share:srv-finance-payroll"}),
        (Classification.CID, HIDDEN_FROM_INTERNAL),
    ],
)
async def test_higher_classification_sees_more(
    client: httpx.AsyncClient,
    use_principal: UsePrincipal,
    classification: Classification,
    visible: set[str],
) -> None:
    use_principal(max_classification=classification, group_ids=WORKS)

    found: set[str] = set()
    for q in PROBES:
        found |= {r.id for r in await search(client, q)}

    assert found & HIDDEN_FROM_INTERNAL == visible


async def test_grants_reveal_only_what_they_name(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    use_principal(
        grants=frozenset({"ticket:SEC-INC-47702", "share:srv-finance-payroll"}), group_ids=WORKS
    )

    found: set[str] = set()
    for q in PROBES:
        found |= {r.id for r in await search(client, q)}

    assert found & HIDDEN_FROM_INTERNAL == {"SEC-INC-47702", "share:srv-finance-payroll"}


async def test_like_wildcards_are_literal(client: httpx.AsyncClient) -> None:
    assert await search(client, "%%") == []
    assert await search(client, "__") == []


async def test_limit_is_respected(client: httpx.AsyncClient) -> None:
    results = await search(client, "fin", limit=2)

    assert len(results) == 2


@pytest.mark.parametrize(
    "params", [{"q": "a"}, {}, {"q": "ab", "limit": 0}, {"q": "ab", "limit": 101}, {"q": "x" * 201}]
)
async def test_invalid_search_is_422(
    client: httpx.AsyncClient, params: dict[str, str | int]
) -> None:
    response = await client.get(API_PREFIX + "/search", params=params)

    assert response.status_code == 422
    assert response.json()["code"] == "validation_failed"


class NothingVisible:
    def tickets(self, principal: Principal) -> ColumnElement[bool]:
        return false()

    def entities(self, principal: Principal) -> ColumnElement[bool]:
        return false()


async def test_visibility_rule_is_injectable(app: FastAPI, client: httpx.AsyncClient) -> None:
    assert isinstance(get_visibility_rule(), ClassificationVisibility)
    app.dependency_overrides[get_visibility_rule] = NothingVisible

    assert await search(client, "finance") == []
    response = await client.get(API_PREFIX + "/entities/firewall_rule:fw-zh-01-88")
    assert response.status_code == 404


async def test_a_ticket_the_caller_does_not_read_is_never_listed(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    """Classification alone is not enough (KN-033 KT-F1): outside the tickets' teams the
    analyst finds the entities, never the tickets. GP-009 (a decided rule change): every
    SOC role reads every firewall ticket, so the analyst finds FW-REQ-31402."""
    use_principal(max_classification=Classification.CID)

    found: set[str] = set()
    for q in PROBES:
        found |= {r.id for r in await search(client, q)}

    assert not found & {"SEC-INC-48213", "SEC-INC-47702"}
    assert "FW-REQ-31402" in found
    assert "firewall_rule:fw-zh-01-88" in found


async def test_a_masked_title_is_found_by_its_id_only(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    """A masked read of the CID incident: its id finds it with the title masked, its
    hidden title never does (no letter-by-letter oracle)."""
    use_principal(grants=frozenset({"ticket:SEC-INC-47702"}))

    by_id = [r for r in await search(client, "47702") if r.kind.value == "ticket"]
    assert [(r.id, r.title) for r in by_id] == [("SEC-INC-47702", CID_MASK)]
    for q in ("client", "statement"):
        assert "SEC-INC-47702" not in {r.id for r in await search(client, q)}, q
