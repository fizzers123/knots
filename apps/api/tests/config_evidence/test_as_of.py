"""Point in time (CF-024, C13): the version in force at a time, and "could person X do Y on
item Z at time T" with the directory facts KNOTS recorded by then."""

from datetime import datetime, timedelta

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth.activations import SYSTEM_ACTOR
from vibesoar_api.auth.directory import (
    GROUPS_SYNCED,
    ROLES_SYNCED,
    DirectoryFacts,
    RoleSync,
    SyncSource,
    groups_payload,
    sync_payload,
)
from vibesoar_api.config_evidence.directory import facts_at
from vibesoar_audit.writer import append_all
from vibesoar_contracts.config import (
    AsOfFactSource,
    ConfigActivationKind,
    ConfigAsOf,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db import models as db

from .conftest import (
    FW_REQUEST,
    KNOWN_SINCE,
    NOW,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from .helpers import History, history


async def _as_of(client: httpx.AsyncClient, at: datetime, **question: str) -> ConfigAsOf:
    response = await client.get("/config/rbac/as-of", params={"at": at.isoformat(), **question})
    assert response.status_code == 200, response.text
    return ConfigAsOf.model_validate(response.json())


async def _read(client: httpx.AsyncClient, at: datetime, user: str = "lmeier") -> ConfigAsOf:
    return await _as_of(client, at, userId=user, ticketId=FW_REQUEST, action="ticket.read")


def _allowed(answer: ConfigAsOf) -> bool:
    assert answer.access is not None
    [decision] = answer.access.decisions
    return decision.allowed


async def _past(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> History:
    done = await history(client, session, caller, repo)
    await session.run_sync(lambda s: append_all(s))
    caller.use("aweber")
    return done


async def test_the_version_in_force_follows_promotions_and_the_rollback(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    done = await _past(client, session, caller, repo)
    at_the_switch_itself = (done.narrowed, done.v3, ConfigActivationKind.PROMOTE)
    before = await _as_of(client, NOW - timedelta(days=31))
    assert (before.version, before.activation) == (None, None)
    expected = [
        (NOW - timedelta(days=1), 1, ConfigActivationKind.BASELINE),
        (done.promoted + timedelta(minutes=30), done.v2, ConfigActivationKind.PROMOTE),
        (done.narrowed + timedelta(minutes=30), done.v3, ConfigActivationKind.PROMOTE),
        (done.rolled_back + timedelta(minutes=30), done.v2, ConfigActivationKind.ROLLBACK),
        at_the_switch_itself,
    ]
    for at, version, kind in expected:
        answer = await _as_of(client, at)
        assert answer.activation is not None
        assert (answer.version, answer.activation.kind) == (version, kind), at
        assert answer.compiled_sha256 is not None
        assert answer.access is None


async def test_could_the_analyst_read_the_request_follows_promotion_and_rollback(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """GP-009 removed in v3: the L1 analyst could read FW-REQ-31402 before, not while v3
    was in force, and again after the rollback."""
    done = await _past(client, session, caller, repo)
    then = await _read(client, done.promoted + timedelta(minutes=30))
    assert then.access is not None
    [read] = then.access.decisions
    assert read.allowed
    assert Role.ANALYST_L1 in read.role_set
    assert then.access.facts.roles_source is AsOfFactSource.DIRECTORY_CACHE
    assert then.access.item_facts_at == caller.now

    narrowed = await _read(client, done.narrowed + timedelta(minutes=30))
    assert narrowed.version == done.v3
    assert narrowed.access is not None
    [denied] = narrowed.access.decisions
    assert (denied.allowed, denied.role_set) == (False, [])

    restored = await _read(client, done.rolled_back + timedelta(minutes=30))
    assert restored.version == done.v2
    assert _allowed(restored)


async def test_every_work_item_action_without_an_action(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    answer = await _as_of(client, NOW, userId="lmeier", ticketId=FW_REQUEST)
    assert answer.access is not None
    actions = {d.action: d for d in answer.access.decisions}
    assert {"ticket.read", "ticket.update", "ticket.comment", "cid.reveal"} <= set(actions)
    assert actions["ticket.read"].allowed


def _token(user: str, at: datetime, roles: set[Role], facts: DirectoryFacts) -> RoleSync:
    return RoleSync(
        user_id=user,
        display_name=user,
        roles=frozenset(roles),
        validated_at=at,
        source=SyncSource.SIGN_IN,
        session_id="s-test",
        facts=facts,
    )


async def _recorded(session: AsyncSession, events: list[tuple[str, dict[str, JsonValue]]]) -> None:
    """Directory changes as ``auth.directory`` writes them, then chained."""
    for event_type, payload in events:
        session.add(
            db.OutboxEvent(
                event_type=event_type,
                aggregate_type="user",
                aggregate_id="lmeier",
                actor_id=SYSTEM_ACTOR,
                payload=payload,
            )
        )
    await session.flush()
    await session.run_sync(lambda s: append_all(s))


async def test_the_directory_facts_are_those_recorded_by_then(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """lmeier signed in as an L1 analyst ten days before; the IdP removed the role after
    the rollback. The answer follows the records, not today's directory cache. Before that
    sign-in KNOTS had learned no roles."""
    done = await _past(client, session, caller, repo)
    first = NOW - timedelta(days=10)
    removed = done.rolled_back + timedelta(minutes=20)
    facts = DirectoryFacts(frozenset({"soc-l1"}), Classification.CONFIDENTIAL)
    analyst = _token("lmeier", first, {Role.ANALYST_L1, Role.EMPLOYEE}, facts)
    employee = _token("lmeier", removed, {Role.EMPLOYEE}, facts)
    await _recorded(
        session,
        [
            (ROLES_SYNCED, sync_payload(analyst, ["analyst_l1", "employee"], [])),
            (GROUPS_SYNCED, groups_payload(analyst, facts, set(), Classification.INTERNAL)),
            (ROLES_SYNCED, sync_payload(employee, [], ["analyst_l1"])),
        ],
    )

    before = await _read(client, done.rolled_back + timedelta(minutes=10))
    assert before.access is not None
    seen = before.access.facts
    assert seen.roles_source is AsOfFactSource.RECORDED
    assert seen.roles_recorded_at is not None
    assert set(seen.eligible_roles) == {Role.ANALYST_L1, Role.EMPLOYEE}
    assert (seen.groups_source, seen.group_ids, seen.clearance) == (
        AsOfFactSource.RECORDED,
        ["soc-l1"],
        Classification.CONFIDENTIAL,
    )
    assert _allowed(before)

    after = await _read(client, removed + timedelta(minutes=5))
    assert after.access is not None
    assert after.access.facts.eligible_roles == [Role.EMPLOYEE]
    assert not _allowed(after)

    earlier = await _read(client, first - timedelta(days=1))
    assert earlier.access is not None
    seen = earlier.access.facts
    assert seen.roles_source is AsOfFactSource.BEFORE_NEXT_RECORD
    assert seen.eligible_roles == []
    assert seen.groups_source is AsOfFactSource.BEFORE_NEXT_RECORD
    assert seen.clearance is Classification.INTERNAL
    assert not _allowed(earlier)


async def test_a_person_unknown_then_has_no_roles(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """The directory cache counts only from when KNOTS had the row (``users.created_at``),
    and long ago nothing was in force yet."""
    caller.use("aweber")
    unknown = await _read(client, NOW, user="nobody.here")
    assert unknown.access is not None
    assert unknown.access.facts.roles_source is AsOfFactSource.UNKNOWN
    assert not _allowed(unknown)
    known = await facts_at(session, "lmeier", KNOWN_SINCE + timedelta(days=1))
    assert (known.roles_source, known.groups_source) == (
        AsOfFactSource.DIRECTORY_CACHE,
        AsOfFactSource.DIRECTORY_CACHE,
    )
    assert Role.ANALYST_L1 in known.eligible_roles
    before = await facts_at(session, "lmeier", KNOWN_SINCE - timedelta(days=1))
    assert (before.roles_source, before.eligible_roles) == (AsOfFactSource.UNKNOWN, [])
    too_early = await _as_of(
        client, NOW - timedelta(days=200), userId="lmeier", ticketId=FW_REQUEST
    )
    assert too_early.version is None
    assert too_early.access is None


async def test_only_auditors_ask_about_a_person(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    """Platform admins read the version in force too, but not a person's access."""
    caller.use("admin1")
    assert (await _as_of(client, NOW)).version == 1
    before = await outbox_count(session)
    response = await client.get(
        "/config/rbac/as-of",
        params={"at": NOW.isoformat(), "userId": "lmeier", "ticketId": FW_REQUEST},
    )
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "no_rule"
    assert await outbox_count(session) == before


@pytest.mark.parametrize(
    ("params", "status"),
    [
        ({"userId": "lmeier", "ticketId": "SEC-INC-99999"}, 404),
        ({"userId": "lmeier", "ticketId": FW_REQUEST, "action": "endpoint.isolate"}, 422),
        ({"userId": "lmeier"}, 422),
        ({"action": "ticket.read"}, 422),
    ],
)
async def test_bad_questions(
    client: httpx.AsyncClient, caller: Caller, params: dict[str, str], status: int
) -> None:
    caller.use("aweber")
    response = await client.get("/config/rbac/as-of", params={"at": NOW.isoformat(), **params})
    assert response.status_code == status, response.text


async def test_every_question_is_one_audit_record_without_the_answer(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    caller.use("aweber")
    before = await outbox_count(session)
    await _read(client, NOW)
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.aggregate_id, event.actor_id) == (
        "config.as_of_read",
        "rbac",
        "aweber",
    )
    payload = event.payload
    assert (payload["subjectUserId"], payload["probedTicketId"], payload["version"]) == (
        "lmeier",
        FW_REQUEST,
        1,
    )
    assert "decisions" not in payload
    assert "allowed" not in str(payload)
    assert await records_and_notes(session, [event]) == [("config.as_of_read", 0, 1)]
