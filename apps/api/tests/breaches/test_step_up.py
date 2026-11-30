"""AN-040, ADR 0028 Q5: every decision of an ``approver`` needs step-up MFA
(``activation.yaml``, ``stepUp``).

The step-up is carried by the role, as for ``ticket.decide``: ``approver`` is a step-up role,
so activating it needs a step-up of at most five minutes (``check_activation``), and every
breach decision needs the role active (``may_decide_breach`` asks for ``ticket.decide``; the
regime decision for the per-type work of the role on ``data_breach``). A DPO whose
``approver`` is eligible but not activated, because the step-up is missing or stale, decides
nothing; the same person after a fresh step-up decides. One test per decision.

At sign-in (AN-045, threat model RA-1 closed): a role that needs step-up never opens by
default. A person whose only role is ``approver``, as the realm's DPOs and sbrunner are,
starts with no role active and decides nothing until they activate ``approver`` with a
fresh step-up; without it every decision answers as for a non-approver.
"""

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.breaches import BreachDraft
from vibesoar_contracts.enums import Role
from vibesoar_policy.roles import (
    STEP_UP_MAX_AGE,
    Activation,
    ActivationRefusal,
    check_activation,
    default_role,
    effective_roles,
    requires_step_up,
)

from . import helpers as h
from .conftest import NOW, Caller, make_principal, outbox_count

ELIGIBLE = frozenset({Role.EMPLOYEE, Role.APPROVER})
"""A DPO who signs in as ``employee`` and activates ``approver`` to decide."""
REALM_APPROVER = frozenset({Role.APPROVER})
"""How the realm has the four DPOs and sbrunner: ``approver`` only, no ``employee``."""
REALM_PEOPLE = (
    ("nmarti", "dpo-ch"),
    ("abrunold", "dpo-ch"),
    ("lschmit", "dpo-eu"),
    ("pwagner", "dpo-eu"),
    ("sbrunner", "ciso-office"),
)
DURATION = timedelta(hours=1)

type Decide = Callable[
    [httpx.AsyncClient, Caller], Awaitable[tuple[str, Callable[[], Awaitable[httpx.Response]]]]
]


def session_of(user_id: str, step_up_at: datetime | None) -> Principal:
    """The principal of a session that tried to activate ``approver`` with ``step_up_at``
    as its last step-up: the roles ``effective_roles`` gives after ``check_activation``."""
    started = effective_roles(ELIGIBLE, (), NOW)
    check = check_activation(
        Role.APPROVER,
        eligible=ELIGIBLE,
        active=started,
        duration=DURATION,
        step_up_at=step_up_at,
        now=NOW,
    )
    opened = (Activation(Role.APPROVER, NOW, NOW + DURATION),) if check else ()
    roles = effective_roles(ELIGIBLE, opened, NOW)
    return make_principal(user_id, *roles, groups=("dpo-ch",))


def signed_in(user_id: str, team: str, step_up_at: datetime | None = None) -> Principal:
    """The principal of a fresh sign-in of an ``approver``-only person: the default role
    (``default_role``, none for them since AN-045) and, when ``step_up_at`` is given, the
    activation of ``approver`` that ``check_activation`` allows with it."""
    default = default_role(REALM_APPROVER)
    opened = [Activation(default, NOW, NOW + DURATION)] if default is not None else []
    started = effective_roles(REALM_APPROVER, opened, NOW)
    if step_up_at is not None and check_activation(
        Role.APPROVER,
        eligible=REALM_APPROVER,
        active=started,
        duration=DURATION,
        step_up_at=step_up_at,
        now=NOW,
    ):
        opened.append(Activation(Role.APPROVER, NOW, NOW + DURATION))
    roles = effective_roles(REALM_APPROVER, opened, NOW)
    return make_principal(user_id, *roles, groups=(team,))


async def _sign_off(
    client: httpx.AsyncClient, caller: Caller
) -> tuple[str, Callable[[], Awaitable[httpx.Response]]]:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket)
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200

    async def decide() -> httpx.Response:
        return await client.post(
            f"/breaches/{ticket}/sign-off/decision",
            json={"decision": "approve", "sha256": assessed.sha256, "note": ""},
        )

    return "dpo-ch-2", decide


async def _draft(
    client: httpx.AsyncClient, caller: Caller
) -> tuple[str, Callable[[], Awaitable[httpx.Response]]]:
    signed = await h.signed_off_breach(client, caller)
    created = await h.draft(client, caller, signed.ticket_id)
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())

    async def decide() -> httpx.Response:
        return await client.post(
            f"/breaches/{found.ticket_id}/drafts/{found.id}/decision",
            json={"decision": "approve", "sha256": found.sha256},
        )

    return "dpo-ch-2", decide


async def _notice(
    client: httpx.AsyncClient, caller: Caller
) -> tuple[str, Callable[[], Awaitable[httpx.Response]]]:
    signed = await h.signed_off_breach(client, caller)
    found = await h.notice(client, caller, signed.ticket_id)

    async def decide() -> httpx.Response:
        return await client.post(
            f"/breaches/{found.ticket_id}/notices/{found.id}/decision",
            json={"decision": "approve", "sha256": found.sha256},
        )

    return "dpo-ch-2", decide


async def _regime(
    client: httpx.AsyncClient, caller: Caller
) -> tuple[str, Callable[[], Awaitable[httpx.Response]]]:
    signed = await h.signed_off_breach(client, caller)

    async def decide() -> httpx.Response:
        return await client.put(
            f"/tickets/{signed.ticket_id}/reporting/fadp-art24/assessment",
            json={
                "applies": True,
                "criteriaMet": ["controller-ch", "high-risk"],
                "rationale": "High risk for the persons concerned.",
            },
        )

    return "dpo-ch-1", decide


DECISIONS: dict[str, Decide] = {
    "decideBreachSignOff": _sign_off,
    "decideBreachDraft": _draft,
    "decideBreachNotice": _notice,
    "decideReportingAssessment": _regime,
}


def test_approver_is_a_step_up_role_and_a_late_step_up_does_not_activate_it() -> None:
    assert requires_step_up(Role.APPROVER)
    for step_up_at in (None, NOW - STEP_UP_MAX_AGE - timedelta(seconds=1), NOW + timedelta(1)):
        check = check_activation(
            Role.APPROVER,
            eligible=ELIGIBLE,
            active=frozenset({Role.EMPLOYEE}),
            duration=DURATION,
            step_up_at=step_up_at,
            now=NOW,
        )
        assert check.refusal is ActivationRefusal.STEP_UP_REQUIRED, step_up_at
        assert session_of("dpo-ch-2", step_up_at).roles == {Role.EMPLOYEE}
    assert session_of("dpo-ch-2", NOW - timedelta(minutes=1)).roles == ELIGIBLE


def test_an_approver_only_person_starts_without_approver() -> None:
    """AN-045 (RA-1 closed): with ``employee`` eligible the session starts as
    ``employee``; with ``approver`` alone (the realm's DPOs and sbrunner) it starts with no
    role, even when the IdP names ``approver`` (before: ``approver``, on the sign-in MFA
    alone)."""
    assert default_role(ELIGIBLE) is Role.EMPLOYEE
    assert default_role(REALM_APPROVER) is None
    assert default_role(REALM_APPROVER, "approver") is None
    for name, team in REALM_PEOPLE:
        assert signed_in(name, team).roles == frozenset(), name
        assert signed_in(name, team, NOW - timedelta(minutes=1)).roles == REALM_APPROVER


@pytest.mark.parametrize("operation", sorted(DECISIONS))
async def test_each_breach_decision_of_a_fresh_sign_in_answers_as_for_a_non_approver(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, operation: str
) -> None:
    """A DPO as the realm has them (``approver`` only) right after sign-in: each breach
    decision answers exactly as for a non-approver (an ``employee``) of the same team, and
    writes nothing.
    After activating ``approver`` with a fresh step-up the same decision passes."""
    decider, decide = await DECISIONS[operation](client, caller)
    before = await outbox_count(session)

    caller.principal = make_principal(decider, Role.EMPLOYEE, groups=("dpo-ch",))
    non_approver = await decide()
    caller.principal = signed_in(decider, "dpo-ch")
    fresh = await decide()
    assert fresh.status_code == non_approver.status_code == 404, (operation, fresh.text)
    assert fresh.json() == non_approver.json(), operation
    assert await outbox_count(session) == before, operation

    caller.principal = signed_in(decider, "dpo-ch", NOW - timedelta(minutes=1))
    decided = await decide()
    assert decided.status_code == 200, (operation, decided.text)
    assert await outbox_count(session) > before, operation


async def test_the_eu_dpos_sign_off_needs_approver_activated(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The same for ``dpo-eu``: an EU breach's sign-off by a fresh sign-in of dpo-eu-2."""
    ticket = await h.create(client, caller, by="dpo-eu-1", controller="eu-subsidiary", parent=None)
    await h.assign(client, caller, ticket, "dpo-eu-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(
        client, caller, ticket, h.content(subjectJurisdictions=["LU"]), by="dpo-eu-1"
    )
    assert (await h.ask_sign_off(client, caller, assessed, by="dpo-eu-1")).status_code == 200
    body = {"decision": "approve", "sha256": assessed.sha256, "note": ""}
    path = f"/breaches/{ticket}/sign-off/decision"
    before = await outbox_count(session)

    caller.principal = make_principal("dpo-eu-2", Role.EMPLOYEE, groups=("dpo-eu",))
    non_approver = await client.post(path, json=body)
    caller.principal = signed_in("dpo-eu-2", "dpo-eu")
    fresh = await client.post(path, json=body)
    assert fresh.status_code == non_approver.status_code == 404, fresh.text
    assert fresh.json() == non_approver.json()
    assert await outbox_count(session) == before

    caller.principal = signed_in("dpo-eu-2", "dpo-eu", NOW - timedelta(minutes=1))
    decided = await client.post(path, json=body)
    assert decided.status_code == 200, decided.text


async def test_sbrunner_decides_a_request_only_after_activating_approver(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """sbrunner (CISO office, ``approver`` only): rkeller's service request waiting for
    approval (one step, any approver: ``approvals.yaml``). A fresh sign-in answers as a
    non-approver (an ``employee``) of the CISO office; after activating ``approver`` with
    a fresh step-up the decision passes."""
    caller.use("rkeller")
    created = await client.post(
        "/tickets",
        json={
            "type": "service_request",
            "title": "Read access to the shared SOC runbook folder",
            "priority": "medium",
            "assignmentGroupId": "soc-l2",
        },
    )
    assert created.status_code == 201, created.text
    ticket = str(created.json()["id"])
    moved = await client.post(
        f"/tickets/{ticket}/transitions", json={"toState": "waiting_for_approval"}
    )
    assert moved.status_code == 200, moved.text
    path = f"/tickets/{ticket}/decision"
    body = {"decision": "approve", "noteMd": "Fine."}
    before = await outbox_count(session)

    caller.principal = make_principal("sbrunner", Role.EMPLOYEE, groups=("ciso-office",))
    non_approver = await client.post(path, json=body)
    caller.principal = signed_in("sbrunner", "ciso-office")
    fresh = await client.post(path, json=body)
    assert fresh.status_code == non_approver.status_code, fresh.text
    assert fresh.status_code in (403, 404), fresh.text
    assert fresh.json() == non_approver.json()
    assert await outbox_count(session) == before

    caller.principal = signed_in("sbrunner", "ciso-office", NOW - timedelta(minutes=1))
    decided = await client.post(path, json=body)
    assert decided.status_code == 200, decided.text
    assert decided.json()["state"] == "approved"


@pytest.mark.parametrize("operation", sorted(DECISIONS))
@pytest.mark.parametrize(
    "step_up_at",
    [None, NOW - STEP_UP_MAX_AGE - timedelta(seconds=1)],
    ids=["no-step-up", "stale-step-up"],
)
async def test_each_breach_decision_without_step_up_is_refused(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    operation: str,
    step_up_at: datetime | None,
) -> None:
    decider, decide = await DECISIONS[operation](client, caller)
    before = await outbox_count(session)

    caller.principal = session_of(decider, step_up_at)
    refused = await decide()
    assert refused.status_code == 404, (operation, refused.text)
    assert await outbox_count(session) == before, operation

    caller.principal = session_of(decider, NOW - timedelta(minutes=1))
    decided = await decide()
    assert decided.status_code == 200, (operation, decided.text)
    assert await outbox_count(session) > before, operation
