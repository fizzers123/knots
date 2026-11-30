"""FT-040: once an ``sla`` version is loaded, it decides the clocks of a new work item.

The configuration runtime binds the loaded version for every request (``use_sla``); here
the tests bind it themselves, as ``test_active_policy.py`` does for RBAC:

- a promoted **shorter** target applies to the next new ticket, and the reference row of
  the policy follows (the foreign key of ``slaPolicyId``);
- a running clock keeps the due time it was given;
- ``slaPolicyId`` may only name a policy the loaded version assigns to the type;
- ``listSlaPolicies`` lists the loaded version's policies;
- without a loaded version the table decides, as before (the rest of this folder).
"""

from dataclasses import replace
from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.tickets import SlaPolicy, Ticket
from vibesoar_db.models import SlaPolicy as SlaPolicyRow
from vibesoar_policy.config.sla.active import use_sla
from vibesoar_policy.config.sla.compiled import CompiledSla
from vibesoar_policy.config.sla.compiler import compile_baseline
from vibesoar_policy.config.sla.guardrails import check_compiled

NEW_INCIDENT = {
    "type": "incident",
    "title": "Suspicious login from 198.51.100.7",
    "priority": "high",
    "classification": "confidential",
    "assignmentGroupId": "soc-l2",
}


def shorter_containment(minutes: int) -> CompiledSla:
    """Version 2: incident-high is contained within ``minutes`` (a shortening, so the gate
    needed no owner approval; ``packages/policy/tests/test_sla_config.py``)."""
    base = compile_baseline()
    policy = base.policies["incident-high"]
    changed = replace(
        policy,
        targets=tuple(
            replace(t, minutes=minutes) if t.name == "containment" else t for t in policy.targets
        ),
    )
    version = replace(base, policies={**base.policies, changed.id: changed})
    assert check_compiled(version) == []
    return version


def _due(ticket: Ticket, clock: str) -> timedelta:
    return next(c.due_at for c in ticket.sla if c.name == clock) - ticket.created_at


async def test_a_promoted_shorter_target_applies_to_the_next_new_ticket(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The running clock of the earlier ticket keeps the due time it was given."""
    before = Ticket.model_validate((await client.post("/tickets", json=NEW_INCIDENT)).json())
    assert _due(before, "containment") == timedelta(minutes=60)

    with use_sla(shorter_containment(30)):
        response = await client.post("/tickets", json=NEW_INCIDENT)
        assert response.status_code == 201
        after = Ticket.model_validate(response.json())
        assert after.sla_policy_id == "incident-high"
        assert _due(after, "containment") == timedelta(minutes=30)
        again = Ticket.model_validate((await client.get(f"/tickets/{before.id}")).json())
        assert _due(again, "containment") == timedelta(minutes=60)

    row = await session.scalar(select(SlaPolicyRow).where(SlaPolicyRow.id == "incident-high"))
    assert row is not None
    await session.refresh(row)
    stored = row.targets["targets"]
    assert isinstance(stored, list)
    assert {"name": "containment", "minutes": 30, "businessHours": False} in stored


async def test_the_loaded_version_names_the_policies_a_type_may_have(
    client: httpx.AsyncClient,
) -> None:
    with use_sla(compile_baseline()):
        refused = await client.post(
            "/tickets",
            json={**NEW_INCIDENT, "priority": "low", "slaPolicyId": "request-high"},
        )
        assert refused.status_code == 422
        assert refused.json()["details"]["field"] == "slaPolicyId"
        named = await client.post(
            "/tickets",
            json={**NEW_INCIDENT, "priority": "low", "slaPolicyId": "incident-critical"},
        )
        assert named.status_code == 201
        ticket = Ticket.model_validate(named.json())
        assert ticket.sla_policy_id == "incident-critical"
        assert [c.name for c in ticket.sla] == ["containment", "analyst-review", "resolution"]


async def test_a_low_incident_gets_the_policy_of_the_loaded_version(
    client: httpx.AsyncClient,
) -> None:
    """The test table has no valid low policy; the loaded baseline has ``incident-low``,
    and its row is written for the foreign key."""
    with use_sla(compile_baseline()):
        response = await client.post("/tickets", json={**NEW_INCIDENT, "priority": "low"})
    assert response.status_code == 201
    ticket = Ticket.model_validate(response.json())
    assert ticket.sla_policy_id == "incident-low"
    assert _due(ticket, "containment") == timedelta(minutes=1440)


async def test_the_policy_list_follows_the_loaded_version(client: httpx.AsyncClient) -> None:
    with use_sla(shorter_containment(45)):
        response = await client.get("/sla-policies")
    assert response.status_code == 200
    listed = {p.id: p for p in (SlaPolicy.model_validate(x) for x in response.json())}
    assert set(listed) == set(compile_baseline().policies)
    containment = next(t for t in listed["incident-high"].targets if t.name == "containment")
    assert containment.minutes == 45
