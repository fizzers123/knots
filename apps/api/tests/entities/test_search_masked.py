"""AN-083: a search hit names its masked title, from the ticket's serialization only.

A masked read of the CID incident (a grant, no ``cid.reveal``) gets the marker and
``["title"]``; a cleared reader who works the team gets the title and ``[]``; an entity hit
names nothing; a real title that equals the marker is text."""

from typing import Protocol

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.platform import SearchResult
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK

pytestmark = pytest.mark.usefixtures("demo")

CID_INCIDENT = "SEC-INC-47702"
CONFIDENTIAL_INCIDENT = "SEC-INC-48213"
WORKS = frozenset({"soc-l2", "network-security"})
"""The demo tickets' teams (as in ``test_search``)."""


class UsePrincipal(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None: ...


async def search(client: httpx.AsyncClient, q: str) -> list[SearchResult]:
    response = await client.get(API_PREFIX + "/search", params={"q": q, "limit": 100})
    assert response.status_code == 200, response.text
    return [SearchResult.model_validate(item) for item in response.json()]


async def test_a_masked_reader_gets_the_title_named(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    use_principal(grants=frozenset({f"ticket:{CID_INCIDENT}"}))
    [hit] = [r for r in await search(client, "47702") if r.kind.value == "ticket"]
    assert (hit.id, hit.title, [str(f) for f in hit.masked_fields]) == (
        CID_INCIDENT,
        CID_MASK,
        ["title"],
    )


async def test_a_cleared_reader_gets_the_title_and_an_empty_list(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    use_principal(max_classification=Classification.CID, group_ids=WORKS)
    [hit] = [r for r in await search(client, "47702") if r.kind.value == "ticket"]
    assert hit.id == CID_INCIDENT
    assert hit.title != CID_MASK
    assert hit.masked_fields == []


async def test_an_entity_hit_names_nothing(
    client: httpx.AsyncClient, use_principal: UsePrincipal
) -> None:
    use_principal(max_classification=Classification.CID, group_ids=WORKS)
    entities = [r for r in await search(client, "mail") if r.kind.value == "entity"]
    assert entities
    assert all(r.masked_fields == [] for r in entities)


async def test_a_real_title_that_reads_like_the_marker_is_text(
    client: httpx.AsyncClient, use_principal: UsePrincipal, session: AsyncSession
) -> None:
    await session.execute(
        update(Ticket).where(Ticket.id == CONFIDENTIAL_INCIDENT).values(title=CID_MASK)
    )
    await session.flush()
    use_principal(max_classification=Classification.CONFIDENTIAL, group_ids=WORKS)
    [hit] = [r for r in await search(client, "48213") if r.kind.value == "ticket"]
    assert (hit.title, hit.masked_fields) == (CID_MASK, [])
