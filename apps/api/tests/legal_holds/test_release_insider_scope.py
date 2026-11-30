"""AN-022 (with AN-021's ``insider_for_release``): releasing a hold over an insider case starts
the case's retention (ADR 0029 IR7), so both release routes answer 503
``insider_config_unavailable`` while no ``insider`` version is loaded; a release of a hold
over an incident alone never reads the domain. The refusal comes after the policy: a
caller who may not release learns nothing of what the hold holds."""

from datetime import UTC, datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_db.models import Ticket
from vibesoar_db.rls import system_writes
from vibesoar_policy.config.insider.active import use_insider
from vibesoar_policy.config.insider.compiler import compile_baseline

from .conftest import DLP, REASON, REFERENCE, Caller, under_demo

CASE = "SEC-ITP-48401"
RELEASE_REASON = "Settlement signed; Legal no longer needs the evidence frozen."


async def _case(session: AsyncSession) -> None:
    async with system_writes(session):
        session.add(
            Ticket(
                id=CASE,
                type=TicketType.INSIDER_CASE,
                title="Insider risk case",
                state="investigating",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 10, 28, 9, tzinfo=UTC),
            )
        )


async def _hold(client: httpx.AsyncClient, caller: Caller, tickets: list[str]) -> str:
    caller.use("ylang")
    ordered = await client.post(
        "/legal-holds",
        json={"legalReference": REFERENCE, "reason": REASON, "ticketIds": tickets},
    )
    assert ordered.status_code == 201, ordered.text
    return str(ordered.json()["id"])


async def test_a_release_over_an_insider_case_fails_closed_and_over_an_incident_does_not(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A caller the policy refuses gets the policy's answer, never the domain's."""
    await _case(session)
    with under_demo():
        over_case = await _hold(client, caller, [CASE])
        over_incident = await _hold(client, caller, [DLP])

        caller.use("mkessler")
        refused = await client.post(
            f"/legal-holds/{over_case}/release", json={"reason": RELEASE_REASON}
        )
        assert refused.status_code == 503, refused.text
        assert refused.json()["details"] == {
            "reason": "insider_config_unavailable",
            "domain": "insider",
        }
        incident = await client.post(
            f"/legal-holds/{over_incident}/release", json={"reason": RELEASE_REASON}
        )
        assert incident.status_code == 200, incident.text

        caller.use("rkeller")
        outsider = await client.post(
            f"/legal-holds/{over_case}/release", json={"reason": RELEASE_REASON}
        )
        assert outsider.status_code == 403, outsider.text

        with use_insider(compile_baseline()):
            caller.use("mkessler")
            requested = await client.post(
                f"/legal-holds/{over_case}/release", json={"reason": RELEASE_REASON}
            )
            assert requested.status_code == 200, requested.text

        caller.use("tbrunner")
        decide = await client.post(
            f"/legal-holds/{over_case}/release/decision", json={"decision": "approve"}
        )
        assert decide.status_code == 503, decide.text
        assert decide.json()["details"]["reason"] == "insider_config_unavailable"
        released_incident = await client.post(
            f"/legal-holds/{over_incident}/release/decision", json={"decision": "approve"}
        )
        assert released_incident.status_code == 200, released_incident.text

        with use_insider(compile_baseline()):
            released = await client.post(
                f"/legal-holds/{over_case}/release/decision", json={"decision": "approve"}
            )
            assert released.status_code == 200, released.text
            assert released.json()["status"] == "released"
