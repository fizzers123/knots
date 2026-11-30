"""One event, one activity entry and one audit record per mutation; models; catalog; queue."""

from datetime import timedelta
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.identity.catalog import ACTIONS, ENTRA_REQUIRE_MFA, ROLE_TEMPLATES
from vibesoar_api.identity.store import membership_entity_id
from vibesoar_api.kernel.queue import ACTIONS_QUEUE as QUEUE
from vibesoar_api.kernel.queue import EXECUTE_RUN_TASK as TASK_NAME
from vibesoar_api.kernel.queue import defer_with_procrastinate
from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import ActionSpec
from vibesoar_connectors_mock.active_directory import ActiveDirectoryMock
from vibesoar_connectors_mock.entra_id import EntraIdMock
from vibesoar_contracts import identity as schemas
from vibesoar_contracts.base import ContractModel
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent

from .conftest import (
    GROUP_OWNERS,
    INCIDENT,
    JANA,
    NOW,
    Caller,
    create_ticket,
    outbox_count,
    outbox_since,
)


async def test_each_identity_mutation_yields_one_event_entry_and_audit_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    access = await create_ticket(client, caller, "rkeller", "access_request")
    joiner = await create_ticket(client, caller, "lhofer", "joiner")
    leaver = await create_ticket(client, caller, "lhofer", "leaver")
    review = await create_ticket(client, caller, "lhofer", "access_review")
    calls: list[tuple[str, str, dict[str, object], str]] = [
        (
            "rkeller",
            "/identity/access-requests",
            {"ticketId": access, "userId": JANA, "groupId": "gg-zh-finance", "reason": "Closing"},
            "identity.access_requested",
        ),
        (
            "lhofer",
            "/identity/joiners",
            {
                "ticketId": joiner,
                "userId": "lbrunner",
                "displayName": "Lea Brunner",
                "templateId": "soc-analyst",
            },
            "identity.joiner_planned",
        ),
        (
            "lhofer",
            "/identity/access-reviews",
            {"ticketId": review, "groupId": "gg-zh-client-advisory"},
            "identity.review_started",
        ),
        (
            "nbaumann",
            f"/identity/access-reviews/{review}/decisions",
            {"userId": JANA, "decision": "confirm", "note": "Still advising clients"},
            "identity.review_decided",
        ),
        (
            "avogel",
            "/identity/response-actions",
            {"ticketId": INCIDENT, "userId": JANA, "action": "revoke_sessions"},
            "identity.response_action_requested",
        ),
        (
            "avogel",
            "/identity/temporary-removals",
            {
                "ticketId": INCIDENT,
                "userId": JANA,
                "groupIds": ["gg-zh-client-advisory"],
                "reason": "Contain the stealer",
            },
            "identity.temporary_removal_requested",
        ),
        (
            "lhofer",
            "/identity/leavers",
            {
                "ticketId": leaver,
                "userId": JANA,
                "effectiveAt": (NOW + timedelta(days=3)).isoformat(),
            },
            "identity.leaver_scheduled",
        ),
    ]
    emitted: list[OutboxEvent] = []
    for who, path, body, event_type in calls:
        caller.use(who)
        before = await outbox_count(session)
        response = await client.post(path, json=body)
        assert response.status_code in {200, 201, 202}, (path, response.text)
        new = await outbox_since(session, before)
        assert [e.event_type for e in new] == [event_type], path
        assert new[0].actor_id == who
        assert "reason" not in new[0].payload
        assert "note" not in new[0].payload
        emitted += new

    caller.use("aweber")
    run_id = (await client.get(f"/identity/tickets/{INCIDENT}/action-runs")).json()[0]["run"]["id"]
    caller.use("skaufmann")
    before = await outbox_count(session)
    decided = await client.post(
        f"/identity/action-runs/{run_id}/decision", json={"decision": "approve"}
    )
    assert decided.status_code == 200, decided.text
    new = await outbox_since(session, before)
    assert [e.event_type for e in new] == ["identity.action_run_decided"]
    emitted += new

    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    for event in emitted:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        assert (event.event_type, entries, records) == (event.event_type, 1, 1)
        entry = await session.scalar(
            select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
        )
        assert entry is not None
        assert entry.via == "identity"
        assert entry.text_md.endswith("via Identity")


async def test_a_refused_mutation_emits_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("lmeier")
    before = await outbox_count(session)
    response = await client.post(
        "/identity/response-actions",
        json={"ticketId": INCIDENT, "userId": JANA, "action": "reset_password"},
    )
    assert response.status_code == 403
    assert await outbox_count(session) == before


def test_role_templates_name_known_groups() -> None:
    names = {t.name for t in ROLE_TEMPLATES}
    assert "Finance Accountant" in names
    for template in ROLE_TEMPLATES:
        assert set(template.group_ids) <= set(GROUP_OWNERS)


async def test_catalog_matches_the_connectors() -> None:
    """The params the API writes are accepted by the connector's own model."""
    specs: dict[str, ActionSpec] = {}
    for mock in (ActiveDirectoryMock(), EntraIdMock()):
        description = await mock.describe()
        specs |= {a.id: a for a in description.actions}
    assert ENTRA_REQUIRE_MFA.id in specs
    for action in ACTIONS.values():
        spec = specs[action.id]
        assert (spec.connector_id, spec.risk_class, spec.blast_radius_limit) == (
            action.connector_id,
            action.risk_class,
            action.blast_radius_limit,
        )
        mine = action.params_model.model_json_schema(by_alias=True)["properties"]
        theirs = spec.params_model.model_json_schema(by_alias=True)["properties"]
        assert set(mine) == set(theirs)


def test_membership_ids_are_entity_ids() -> None:
    assert membership_entity_id("jmeier", "gg-zh-finance") == "group:gg-zh-finance:member:jmeier"


@pytest.mark.parametrize(
    ("model", "valid", "invalid"),
    [
        (
            schemas.AccessRequestCreate,
            {
                "ticketId": "ACC-REQ-50001",
                "userId": "jmeier",
                "groupId": "gg-zh-finance",
                "reason": "x",
            },
            {
                "ticketId": "ACC-REQ-50001",
                "userId": "jmeier",
                "groupId": "GG Finance",
                "reason": "x",
            },
        ),
        (
            schemas.JoinerCreate,
            {
                "ticketId": "ACC-JNR-50001",
                "userId": "lbrunner",
                "displayName": "L",
                "templateId": "soc-analyst",
            },
            {
                "ticketId": "ACC-JNR-50001",
                "userId": "lbrunner",
                "displayName": "",
                "templateId": "soc-analyst",
            },
        ),
        (
            schemas.MoverCreate,
            {"ticketId": "ACC-MVR-50001", "userId": "jmeier", "templateId": "client-advisor"},
            {
                "ticketId": "ACC-MVR-50001",
                "userId": "jmeier",
                "templateId": "client-advisor",
                "x": 1,
            },
        ),
        (
            schemas.LeaverCreate,
            {
                "ticketId": "ACC-LVR-50001",
                "userId": "jmeier",
                "effectiveAt": "2026-11-30T17:00:00Z",
            },
            {"ticketId": "ACC-LVR-50001", "userId": "jmeier", "effectiveAt": "2026-11-30T17:00:00"},
        ),
        (
            schemas.AccessReviewCreate,
            {"ticketId": "ACC-REV-50001", "groupId": "gg-zh-finance"},
            {"ticketId": "not-a-ticket", "groupId": "gg-zh-finance"},
        ),
        (
            schemas.ReviewDecisionRequest,
            {"userId": "jmeier", "decision": "revoke"},
            {"userId": "jmeier", "decision": "maybe"},
        ),
        (
            schemas.ResponseActionCreate,
            {"ticketId": INCIDENT, "userId": "jmeier", "action": "reset_password"},
            {"ticketId": INCIDENT, "userId": "jmeier", "action": "wipe_device"},
        ),
        (
            schemas.TemporaryRemovalCreate,
            {
                "ticketId": INCIDENT,
                "userId": "jmeier",
                "groupIds": ["gg-zh-finance"],
                "reason": "x",
            },
            {"ticketId": INCIDENT, "userId": "jmeier", "groupIds": [], "reason": "x"},
        ),
        (
            schemas.RoleTemplate,
            {
                "id": "finance-accountant",
                "name": "Finance Accountant",
                "groupIds": ["gg-zh-finance"],
            },
            {"id": "finance-accountant", "name": "Finance Accountant", "groupIds": []},
        ),
    ],
)
def test_request_models_accept_valid_and_reject_invalid(
    model: type[ContractModel], valid: dict[str, object], invalid: dict[str, object]
) -> None:
    model.model_validate(valid)
    with pytest.raises(ValidationError):
        model.model_validate(invalid)


async def test_deferring_inserts_one_procrastinate_job_per_run(session: AsyncSession) -> None:
    """Deferring a run that is already waiting raises no error and adds no second job."""
    run_id = uuid4()
    await defer_with_procrastinate(session, run_id)
    await defer_with_procrastinate(session, run_id)
    rows = (
        await session.execute(
            text(
                "SELECT queue_name, task_name, args->>'run_id', queueing_lock "
                "FROM procrastinate_jobs WHERE queueing_lock = :lock"
            ),
            {"lock": f"action-run:{run_id}"},
        )
    ).all()
    assert [tuple(r) for r in rows] == [(QUEUE, TASK_NAME, str(run_id), f"action-run:{run_id}")]
