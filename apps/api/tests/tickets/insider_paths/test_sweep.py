"""AN-023: the person sweep. Deny by default: every contract ``GET`` route is called with the
person (``entityId`` ``user:u10227``, ``userId`` ``u10227``, the trigger incident as
``ticketId``, every queue, and the person, the stub's title and the case prefix as ``q``)
by the readers of the world, ``omni`` (every other right, the reveal too) first, and no
answer names an insider case. A new route is swept automatically, so it fails here until it
leaves insider cases out.

Allowlisted, with the reason:

- the ``insider_cases`` and ``legal_holds`` tags: AN-022's closed door (the case's own
  routes; holds carry ids and dates only, reached by Legal and the auditor, never from a
  person);
- ``listTicketStubs``: the stub list, which no person or text filter can reach
  (``test_lists_and_search``);
- ``exportAuditRecords`` and ``searchAuditRecords`` (``auditor`` only): the case's own
  records, pseudonyms only (``test_person_paths.test_the_audit_export_carries_pseudonyms_only``
  searches by the person and finds no case).
"""

import uuid

import httpx
import pytest
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.routes import ROUTES, Route

from .conftest import DLP, READERS, SUBJECT, Caller, no_case_in, open_revealed, use, world

ALLOWED_TAGS = frozenset({"insider_cases", "legal_holds"})
ALLOWED_ROUTES = frozenset({"listTicketStubs", "exportAuditRecords", "searchAuditRecords"})
PATH_VALUES = {
    "entityId": SUBJECT,
    "userId": "u10227",
    "ticketId": DLP,
    "regimeId": "finma",
    "domain": "insider",
    "tagId": "insider",
}
QUERY_TEXTS = ("u10227", "Insider", "SEC-ITP")
QUERY_VALUES: dict[str, str] = {
    "involved": "me",
    "entityId": SUBJECT,
    "userId": "u10227",
    "subjectId": SUBJECT,
    "ticketId": DLP,
    "status": "all",
    "includeTesting": "true",
}


@pytest.fixture(autouse=True)
def _limits_for_the_sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("MUTATIONS_PER_WINDOW", "MUTATIONS_PER_ADDRESS_PER_WINDOW"):
        monkeypatch.setenv(f"VIBESOAR_SECURITY_RATE_LIMIT_{name}", "100000")


def _swept() -> list[Route]:
    return [
        r
        for r in ROUTES
        if r.method == "GET" and r.tag not in ALLOWED_TAGS and r.operation_id not in ALLOWED_ROUTES
    ]


def _aliases(model: type[BaseModel] | None) -> set[str]:
    if model is None:
        return set()
    return {f.alias or name for name, f in model.model_fields.items()}


def _queries(route: Route) -> list[dict[str, str]]:
    names = _aliases(route.query)
    base = {k: v for k, v in QUERY_VALUES.items() if k in names}
    found = [{}, base]
    if "q" in names:
        found += [{**base, "q": text} for text in QUERY_TEXTS]
    return found


def _paths(route: Route, queues: list[str]) -> list[str]:
    path = route.path
    for name in route.path_params:
        if name == "queueId":
            continue
        path = path.replace("{" + name + "}", PATH_VALUES.get(name) or str(uuid.uuid4()))
    if "{queueId}" in path:
        return [path.replace("{queueId}", q) for q in queues]
    return [path]


async def test_no_get_route_leads_from_the_person_to_a_case(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    routes = _swept()
    assert len(routes) > 100, "the sweep finds the contract's GET routes"
    with world():
        opened = await open_revealed(client, caller, session)
        leaks: list[tuple[str, str, str]] = []
        for who in READERS:
            use(caller, who)
            listed = await client.get("/queues")
            queues = [q["id"] for q in listed.json()] if listed.status_code == 200 else []
            for route in routes:
                for path in _paths(route, queues):
                    for params in _queries(route):
                        answer = await client.get(path, params=params)
                        if not no_case_in(answer.text, opened.case_id):
                            leaks.append((who, route.operation_id, str(params)))
        assert leaks == [], "\n".join(map(str, leaks))
