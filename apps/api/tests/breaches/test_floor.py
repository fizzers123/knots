"""AN-040: breach rights by the floor (ADR 0028 PD7, ``PolicySet.work_scope``, AN-015).

An ``approver`` works breaches only as a member of a bound group (the DPO teams). sbrunner
is an ``approver`` of ``ciso-office``: the role's row names ``data_breach`` work, the floor
gives him none. He holds no right on breaches, so every breach route and the register
answer him 404, the very answer a breach id that does not exist gets (no oracle). The DPO
teams keep their rights (the other tests of this folder, unchanged)."""

import re
import uuid

import httpx
import pytest

from vibesoar_api.breaches import rights
from vibesoar_contracts.enums import Role
from vibesoar_contracts.fixtures import VALID
from vibesoar_contracts.routes import ROUTES, Route
from vibesoar_policy import active_policy

from . import helpers as h
from .conftest import PRINCIPALS, Caller, make_principal
from .test_access import Call, call, every_call

OUTSIDER = "sbrunner"
NOWHERE = "SEC-PDB-99999"
"""A breach id that does not exist: the answer the outsider must get for a real one."""
NO_RIGHT_ON_BREACHES = "tadmin"
"""With no breach in the path, the outsider gets the answer of a caller without any right
on breaches."""
BREACH_ID = re.compile(r"SEC-PDB-\d+")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
OPERATIONS = (
    "getBreachAssessment",
    "getBreachDiscovery",
    "listBreachDrafts",
    "listBreachNotices",
    "listBreachRegister",
    "getBreachVocabularies",
    "exportBreachRegister",
    "createBreach",
    "correctBreachDiscoveredAt",
    "decideBreachDiscoveredAt",
    "updateBreachAssessment",
    "requestBreachSignOff",
    "decideBreachSignOff",
    "createBreachDraft",
    "decideBreachDraft",
    "createBreachNotice",
    "decideBreachNotice",
    "recordBreachNoticeSent",
)


@pytest.fixture(autouse=True)
def _limits_for_the_sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    """The route sweep sends many writes from one address: the limits of NFR-11 would
    answer 429 before the route did (they are tested elsewhere)."""
    for name in ("MUTATIONS_PER_WINDOW", "MUTATIONS_PER_ADDRESS_PER_WINDOW"):
        monkeypatch.setenv(f"VIBESOAR_SECURITY_RATE_LIMIT_{name}", "100000")


def _nowhere(item: Call) -> Call:
    """The same call on breaches, drafts and notices that do not exist."""
    path = BREACH_ID.sub(NOWHERE, item.path)
    path = UUID.sub(lambda _: str(uuid.uuid4()), path)
    return Call(item.operation, item.method, path, item.body)


def _answer(response: httpx.Response) -> tuple[int, object]:
    return response.status_code, response.json()


def test_the_row_names_breach_work_but_the_floor_gives_the_outsider_none() -> None:
    policy = active_policy()
    assert "data_breach" in {t.value for t in policy.work_type_rules[Role.APPROVER]}
    outsider = PRINCIPALS[OUTSIDER]
    assert outsider.roles == {Role.APPROVER}
    assert not rights.works_breaches(outsider)
    assert not rights.reads_register(outsider)
    assert not rights.has_breach_rights(outsider)
    for name in ("dpo-ch-1", "dpo-eu-1"):
        assert rights.works_breaches(PRINCIPALS[name]), name
        assert rights.reads_register(PRINCIPALS[name]), name
    assert rights.reads_register(PRINCIPALS["aweber"])
    assert not rights.works_breaches(PRINCIPALS["aweber"])
    assert not rights.has_breach_rights(PRINCIPALS["tadmin"])


@pytest.mark.parametrize("operation", OPERATIONS)
async def test_an_approver_outside_the_dpo_teams_gets_404_as_for_nothing(
    client: httpx.AsyncClient, caller: Caller, operation: str
) -> None:
    calls = await every_call(client, caller)
    assert {c.operation for c in calls} == set(OPERATIONS)
    [item] = [c for c in calls if c.operation == operation]
    caller.use(OUTSIDER)
    answered = await call(client, item)
    assert answered.status_code == 404, (operation, answered.text)
    if "{ticketId}" in _template(operation):
        nothing = await call(client, _nowhere(item))
    else:
        caller.use(NO_RIGHT_ON_BREACHES)
        nothing = await call(client, item)
    assert _answer(answered) == _answer(nothing), operation


async def test_a_breach_from_the_incident_answers_as_from_a_missing_parent(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    body: dict[str, object] = {
        "controllerId": "example-privatbank-ag",
        "title": "A breach",
        "discoveredAt": h.AWARE.isoformat(),
        "discoveredRationale": "Seen.",
    }
    caller.use(OUTSIDER)
    answers = [
        await client.post("/breaches", json=body | extra)
        for extra in ({}, {"parentId": "SEC-INC-48213"}, {"parentId": "SEC-INC-99999"})
    ]
    assert [a.status_code for a in answers] == [404, 404, 404], [a.text for a in answers]
    assert len({str(_answer(a)) for a in answers}) == 1


async def test_the_register_and_its_export_are_404_not_an_empty_page(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    await h.signed_off_breach(client, caller)
    for path in ("/breaches/register", "/breaches/register/export?format=jsonl"):
        caller.use("dpo-ch-1")
        assert (await client.get(path)).status_code == 200, path
        caller.use(OUTSIDER)
        assert (await client.get(path)).status_code == 404, path


async def test_a_dpo_team_member_keeps_every_right_and_another_team_does_not_add_one(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The floor is the team, not the only team: an approver in ``dpo-ch`` and in
    ``ciso-office`` works the breaches of ``dpo-ch`` as before."""
    signed = await h.signed_off_breach(client, caller)
    both = make_principal("dpo-ch-3", Role.APPROVER, groups=("dpo-ch", "ciso-office"))
    caller.principal = both
    for path in (
        f"/breaches/{signed.ticket_id}/assessment",
        "/breaches/register",
        "/breaches/vocabularies",
    ):
        assert (await client.get(path)).status_code == 200, path


def _template(operation: str) -> str:
    [route] = [r for r in ROUTES if r.operation_id == operation]
    return route.path


def _swept() -> list[Route]:
    return [r for r in ROUTES if "{ticketId}" in r.path]


def _path(route: Route, ticket_id: str) -> str:
    path = route.path.replace("{ticketId}", ticket_id)
    values = {"regimeId": "fadp-art24", "tagId": "breach"}
    for name in route.path_params:
        if name != "ticketId":
            path = path.replace("{" + name + "}", values.get(name) or str(uuid.uuid4()))
    return path


def _body(route: Route) -> object | None:
    if route.body is None:
        return None
    examples = next((v for k, v in VALID.items() if k is route.body), None)
    assert examples, f"{route.operation_id}: no valid example of {route.body.__name__}"
    return examples[0]


async def _sweep_call(client: httpx.AsyncClient, route: Route, path: str) -> httpx.Response:
    body = _body(route)
    if body is None:
        return await client.request(route.method, path)
    return await client.request(route.method, path, json=body)


def _reason(response: httpx.Response) -> object:
    try:
        document = response.json()
    except ValueError:
        return None
    return document.get("details", {}).get("reason") if isinstance(document, dict) else None


async def test_every_ticket_route_answers_the_outsider_a_breach_as_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The identical-answer check of the route sweep (AN-022's pattern): for every contract
    route by ``{ticketId}``, the outsider's answer for a real breach equals the answer for a
    breach id that does not exist, and is never a success."""
    signed = await h.signed_off_breach(client, caller)
    routes = _swept()
    assert len(routes) > 40, "the sweep finds the ticket-bound routes"
    leaks: list[tuple[str, int, int]] = []
    caller.use(OUTSIDER)
    for route in routes:
        answered = await _sweep_call(client, route, _path(route, signed.ticket_id))
        nothing = await _sweep_call(client, route, _path(route, NOWHERE))
        same = (answered.status_code, _reason(answered)) == (nothing.status_code, _reason(nothing))
        if answered.status_code < 400 or not same:
            leaks.append((route.operation_id, answered.status_code, nothing.status_code))
    assert leaks == [], "\n".join(map(str, leaks))
