"""CF-012: the list scope, the single read and the queues follow the active ``PolicySet``.

``reader_scope`` (the SQL half of every list) and the per-ticket read policy both read
``active_policy()``, so a policy set with ``use_policy`` changes them together:

- without GP-009's per-type reads, the SOC no longer lists or opens a firewall change it
  does not work on;
- with a per-type read the baseline lacks (identity requests for ``analyst_l1``), the
  SQL half lets the ticket through, so the list and the single read still agree;
- the personal and group queues follow the rules of the active policy.

Under ``BASELINE`` everything is as in ``test_soc_firewall_read.py``.
"""

from dataclasses import replace
from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.tickets.listing import reader_scope
from vibesoar_contracts.enums import Classification, Priority, Role, TicketType
from vibesoar_db.models import Ticket
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy import BASELINE, Action, PolicySet, active_policy, use_policy
from vibesoar_policy.engine import Scope

from .conftest import Caller, make_principal

FW_CHG = "FW-CHG-48245"
ACC_REQ = "ACC-REQ-48258"
AVOGEL = make_principal("avogel", Role.ANALYST_L1, groups=("soc-l1",))
"""SOC L1: works no firewall or identity ticket here."""

NO_TYPE_READS = replace(BASELINE, type_read_rules={})
"""The baseline without GP-009's per-type reads."""
L1_READS_ACCESS_REQUESTS = replace(
    BASELINE,
    type_read_rules={
        **BASELINE.type_read_rules,
        Role.ANALYST_L1: {
            **BASELINE.type_read_rules[Role.ANALYST_L1],
            TicketType.ACCESS_REQUEST: Scope.GLOBAL,
        },
    },
)
"""A per-type read the baseline does not have: ``analyst_l1`` reads identity requests."""


def _without(role: Role, *actions: Action) -> PolicySet:
    """The baseline with ``actions`` removed from ``role``'s rules."""
    rules = {r: dict(row) for r, row in BASELINE.rules.items()}
    for action in actions:
        del rules[role][action]
    return replace(BASELINE, rules=rules)


def _with_read(role: Role, scope: Scope) -> PolicySet:
    rules = {r: dict(row) for r, row in BASELINE.rules.items()}
    rules[role][Action.TICKET_READ] = scope
    return replace(BASELINE, rules=rules)


def _ticket(ticket_id: str, ticket_type: TicketType, group: str) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title=f"CF-012 {ticket_type.value}",
        state="open",
        priority=Priority.MEDIUM,
        classification=Classification.INTERNAL,
        assignment_group_id=group,
        requester_id="lmeier",
        created_by="lmeier",
        created_at=datetime(2026, 10, 25, 8, tzinfo=UTC),
    )


@pytest.fixture
async def firewall_and_identity(session: AsyncSession) -> None:
    await apply_system_scope(session)
    session.add_all(
        [
            _ticket(FW_CHG, TicketType.FIREWALL_CHANGE, "network-security"),
            _ticket(ACC_REQ, TicketType.ACCESS_REQUEST, "ciso-office"),
        ]
    )
    await session.flush()


async def _listed(client: httpx.AsyncClient) -> set[str]:
    response = await client.get("/tickets", params={"limit": "200", "status": "all"})
    assert response.status_code == 200, response.text
    return {t["id"] for t in response.json()["items"]}


async def _read(client: httpx.AsyncClient, ticket_id: str) -> int:
    return (await client.get(f"/tickets/{ticket_id}")).status_code


def _sql(policy: PolicySet) -> str:
    with use_policy(policy):
        terms = reader_scope(AVOGEL)
    compiled = [str(t.compile(compile_kwargs={"literal_binds": True})) for t in terms]
    return " AND ".join(compiled)


def test_reader_scope_builds_its_sql_from_the_active_policy() -> None:
    """A role that reads every ticket in the active policy is not narrowed at all; without
    the read rule a business role keeps its team and assignments, nothing else. Each
    ``use_policy`` restores the baseline after it."""
    baseline = _sql(BASELINE)
    assert active_policy() is BASELINE
    assert "tickets.type IN ('firewall_change', 'firewall_request', 'rule_recertification')" in (
        baseline
    )
    assert "tickets.type IN" not in _sql(NO_TYPE_READS)
    assert "'access_request'" in _sql(L1_READS_ACCESS_REQUESTS)
    with use_policy(_with_read(Role.ANALYST_L1, Scope.GLOBAL)):
        assert reader_scope(AVOGEL) == ()
    without_read = _sql(_without(Role.ANALYST_L1, Action.TICKET_READ))
    assert "tickets.requester_id" not in without_read
    assert "tickets.type IN" not in without_read
    assert _sql(BASELINE) == baseline


@pytest.mark.usefixtures("firewall_and_identity")
async def test_list_and_single_read_follow_a_policy_without_per_type_reads(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Both follow the policy in force, and the baseline again once it ends."""
    caller.principal = AVOGEL
    assert await _read(client, FW_CHG) == 200
    assert FW_CHG in await _listed(client)

    with use_policy(NO_TYPE_READS):
        assert await _read(client, FW_CHG) == 404
        assert FW_CHG not in await _listed(client)
        assert (await client.get("/search", params={"q": FW_CHG})).json() == []

    assert await _read(client, FW_CHG) == 200
    assert FW_CHG in await _listed(client)


@pytest.mark.usefixtures("firewall_and_identity")
async def test_a_wider_per_type_read_widens_the_list_scope_too(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The list's SQL half lets the newly readable type through."""
    caller.principal = AVOGEL
    assert await _read(client, ACC_REQ) == 404
    assert ACC_REQ not in await _listed(client)

    with use_policy(L1_READS_ACCESS_REQUESTS):
        assert await _read(client, ACC_REQ) == 200
        assert ACC_REQ in await _listed(client)

    assert await _read(client, ACC_REQ) == 404
    assert ACC_REQ not in await _listed(client)


async def _queues(client: httpx.AsyncClient) -> set[str]:
    response = await client.get("/queues")
    assert response.status_code == 200, response.text
    return {q["id"] for q in response.json()}


async def test_personal_queues_follow_the_active_rules(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """msteiner is an approver: the approvals and watching queues follow the decide and
    watch rules in force."""
    caller.use("msteiner")
    assert {"approvals", "watching"} <= await _queues(client)
    with use_policy(_without(Role.APPROVER, Action.TICKET_DECIDE, Action.TICKET_WATCH)):
        queues = await _queues(client)
        assert "approvals" not in queues
        assert "watching" not in queues
        assert (await client.get("/queues/approvals/tickets")).status_code == 404
    assert {"approvals", "watching"} <= await _queues(client)


async def test_group_queues_follow_the_active_read_scope(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """aweber, the auditor, reads every ticket and so sees every team's queue; with a read
    scope of their own work only they see none, being in no team."""
    caller.use("aweber")
    groups = {"soc-l2", "network-security", "service-desk"}
    assert groups <= await _queues(client)
    with use_policy(_with_read(Role.AUDITOR, Scope.WORK)):
        assert not groups & await _queues(client)
        assert (await client.get("/queues/network-security/tickets")).status_code == 404
    assert groups <= await _queues(client)
