"""Automation rules over HTTP: read, switch on with four-eyes for risky rules, switch off,
and runs under row level security."""

import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.automations import AutomationRule, AutomationRun, AutomationRunStatus
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import Classification, Priority, RiskClass, TicketType
from vibesoar_db.models import AutomationRule as RuleRow
from vibesoar_db.models import AutomationRun as RunRow
from vibesoar_db.models import Ticket

from .conftest import NOW, Caller, assert_one_record_each, outbox_count, outbox_since

REASON = {"reason": "Phishing campaign against the bank"}


@pytest.fixture
async def rules(session: AsyncSession) -> None:
    trigger = {"kind": "signal_received", "signalKind": "reported_mail"}
    session.add_all(
        [
            RuleRow(
                id="risky-rule",
                name="Purge reported phishing",
                trigger=trigger,
                conditions=[{"field": "sourceId", "op": "equals", "value": "report-phishing"}],
                playbook_id="phishing-purge",
                enabled=False,
                requires_approval=True,
                max_risk_class=RiskClass.HIGH,
                created_at=NOW,
                updated_at=NOW,
            ),
            RuleRow(
                id="safe-rule",
                name="Open a hunt task",
                trigger={"kind": "ticket_created"},
                conditions=[],
                playbook_id="ioc-block",
                enabled=False,
                requires_approval=False,
                max_risk_class=RiskClass.LOW,
                created_at=NOW,
                updated_at=NOW,
            ),
        ]
    )
    await session.flush()


async def rule(client: httpx.AsyncClient, rule_id: str) -> AutomationRule:
    response = await client.get(f"/automations/{rule_id}")
    assert response.status_code == 200, response.text
    return AutomationRule.model_validate(response.json())


async def test_risky_rules_need_a_second_person(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, rules: None
) -> None:
    caller.use("pfrei")
    before = await outbox_count(session)
    first = await client.post("/automations/risky-rule/enable", json=REASON)
    assert first.status_code == 200, first.text
    requested = AutomationRule.model_validate(first.json())
    assert (requested.enabled, requested.enable_requested_by) == (False, "pfrei")

    again = await client.post("/automations/risky-rule/enable", json=REASON)
    assert (again.status_code, again.json()["details"]["reason"]) == (403, "second_person_required")

    caller.use("mlead")
    second = AutomationRule.model_validate(
        (await client.post("/automations/risky-rule/enable", json=REASON)).json()
    )
    assert (second.enabled, second.enabled_by, second.enable_requested_by) == (
        True,
        "mlead",
        "pfrei",
    )
    assert (await client.post("/automations/risky-rule/enable", json=REASON)).status_code == 409

    off = AutomationRule.model_validate(
        (await client.post("/automations/risky-rule/disable", json=REASON)).json()
    )
    assert (off.enabled, off.enabled_by, off.enable_requested_by) == (False, None, None)
    assert (await client.post("/automations/risky-rule/disable", json=REASON)).status_code == 409

    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [
        "automation_rule.enable_requested",
        "automation_rule.enabled",
        "automation_rule.disabled",
    ]
    await assert_one_record_each(session, events)


async def test_a_low_risk_rule_is_switched_on_by_one_person(
    client: httpx.AsyncClient, caller: Caller, rules: None
) -> None:
    caller.use("pfrei")
    on = AutomationRule.model_validate(
        (await client.post("/automations/safe-rule/enable", json=REASON)).json()
    )
    assert (on.enabled, on.enabled_by, on.enable_requested_by) == (True, "pfrei", None)


async def test_a_pending_request_can_be_withdrawn(
    client: httpx.AsyncClient, caller: Caller, rules: None
) -> None:
    caller.use("pfrei")
    await client.post("/automations/risky-rule/enable", json=REASON)
    withdrawn = AutomationRule.model_validate(
        (await client.post("/automations/risky-rule/disable", json=REASON)).json()
    )
    assert withdrawn.enable_requested_by is None
    caller.use("mlead")
    after = AutomationRule.model_validate(
        (await client.post("/automations/risky-rule/enable", json=REASON)).json()
    )
    assert (after.enabled, after.enable_requested_by) == (False, "mlead")


async def test_who_may_do_what(client: httpx.AsyncClient, caller: Caller, rules: None) -> None:
    for name in ("admin1", "aweber", "lmeier"):
        caller.use(name)
        assert (await client.post("/automations/safe-rule/enable", json=REASON)).status_code == 403
    caller.use("lmeier")
    assert (await client.get("/automations")).status_code == 403
    for name in ("admin1", "aweber", "pfrei"):
        caller.use(name)
        listed = (await client.get("/automations")).json()
        assert [r["id"] for r in listed] == ["risky-rule", "safe-rule"]
    assert (await client.get("/automations/nope")).status_code == 404


async def test_the_database_enforces_four_eyes_too(session: AsyncSession, rules: None) -> None:
    with pytest.raises(DBAPIError):
        async with session.begin_nested():
            await session.execute(
                update(RuleRow)
                .where(RuleRow.id == "risky-rule")
                .values(
                    enabled=True,
                    enabled_by="pfrei",
                    enabled_at=NOW,
                    enable_requested_by="pfrei",
                    enable_requested_at=NOW,
                )
            )


async def test_runs_on_work_items_follow_their_visibility(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, rules: None
) -> None:
    from sqlalchemy import text

    await session.execute(text("RESET ROLE"))
    session.add(
        Ticket(
            id="SEC-INC-48300",
            type=TicketType.INCIDENT,
            title="Phishing",
            state="new",
            priority=Priority.HIGH,
            classification=Classification.INTERNAL,
            assignment_group_id="soc-l1",
            created_at=NOW,
        )
    )
    await session.flush()
    for minutes, ticket, status in (
        (3, "SEC-INC-48300", AutomationRunStatus.STARTED),
        (2, None, AutomationRunStatus.SKIPPED),
    ):
        session.add(
            RunRow(
                id=uuid.uuid4(),
                rule_id="risky-rule",
                triggered_at=NOW - timedelta(minutes=minutes),
                trigger_ref=f"signal-{minutes}",
                ticket_id=ticket,
                playbook_run_id=uuid.uuid4() if ticket else None,
                status=status,
                message=None if ticket else "no_work_item",
            )
        )
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))
    caller.use("pfrei")
    page = Page[AutomationRun].model_validate(
        (await client.get("/automations/risky-rule/runs")).json()
    )
    assert [r.status for r in page.items] == [
        AutomationRunStatus.SKIPPED,
        AutomationRunStatus.STARTED,
    ]
    caller.use("admin1")
    admin = Page[AutomationRun].model_validate(
        (await client.get("/automations/risky-rule/runs")).json()
    )
    assert [r.trigger_ref for r in admin.items] == ["signal-2"]
    first = await client.get("/automations/risky-rule/runs", params={"limit": 1})
    assert first.json()["nextCursor"] is not None
