"""FT-030 step 2a: the suppression records at the service level (ADR 0025 S2, S3, S5).

One audit record and one activity entry per create and expire; a refusal writes nothing and
names its reason code; expiry ends a suppression on a frozen clock. Database tests: the
merge queue proves them (this PC refuses the test database).
"""

from datetime import timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions import service
from vibesoar_api.suppressions.service import GuardrailsInForce
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionCreate,
    SuppressionDetectionKey,
    SuppressionScope,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_db.models import Suppression, SuppressionRevision
from vibesoar_policy.config.detection.compiler import compile_baseline

from .conftest import (
    AVOGEL,
    AWEBER,
    CID_HOME,
    DC,
    DC_IP,
    FIREWALL,
    HOME,
    NOW,
    PRINTER,
    RKELLER,
    as_person,
    as_system,
    assert_one_entry_and_record_each,
    events,
)

V1 = GuardrailsInForce(compile_baseline().guardrails, 1)
SCOPE = SuppressionScope(
    source_id="fortianalyzer",
    kinds=[SignalKind.ALERT],
    severities=[SignalSeverity.MEDIUM],
    detection=SuppressionDetectionKey(category="network-anomaly", title_prefix="tcp_port_scan"),
    entities=["ip:198.51.100.110", PRINTER],
)
REQUEST = SuppressionCreate(
    ticket_id=HOME,
    reason="Printer discovery of PRT-ZH-01 every hour, reported as a port scan.",
    scope=SCOPE,
    expires_at=NOW + timedelta(days=7),
)


def request(**scope: object) -> SuppressionCreate:
    data = SCOPE.model_dump(by_alias=False)
    data.update(scope)
    return REQUEST.model_copy(update={"scope": SuppressionScope.model_validate(data)})


async def refusals(session: AsyncSession, who: Principal, body: SuppressionCreate) -> list[str]:
    await as_person(session, who)
    before = len(await events(session))
    await as_person(session, who)
    with pytest.raises(ApiError) as error:
        await service.create(session, who, body, NOW, guardrails=V1)
    assert error.value.status == 422
    reasons = error.value.details.get("reasons")
    assert isinstance(reasons, list)
    assert len(await events(session)) == before, "a refusal writes nothing"
    return [str(r) for r in reasons]


async def test_a_request_is_recorded_with_one_entry_and_one_record(session: AsyncSession) -> None:
    """A request hides nothing before its approval (Q2): it has no start."""
    await as_person(session, AVOGEL)
    created = await service.create(session, AVOGEL, REQUEST, NOW, guardrails=V1)
    assert (created.state, created.width, created.revision, created.guardrails_version) == (
        SuppressionState.REQUESTED,
        SuppressionWidth.ENTITIES,
        1,
        "detection:1",
    )
    assert created.starts_at is None
    await as_system(session)
    revision = await session.scalar(
        select(SuppressionRevision).where(SuppressionRevision.suppression_id == created.id)
    )
    assert revision is not None
    assert revision.scope["sourceId"] == "fortianalyzer"
    found = await events(session)
    assert [(e.event_type, e.aggregate_type, e.aggregate_id) for e in found] == [
        ("suppression.requested", "suppression", created.id)
    ]
    payload = found[0].payload
    assert payload["ticketId"] == HOME
    assert REQUEST.reason not in str(payload), "the reason text never travels"
    assert "198.51.100.110" not in str(payload)
    await assert_one_entry_and_record_each(session, found)


async def test_without_a_detection_version_nothing_is_created(session: AsyncSession) -> None:
    await as_person(session, AVOGEL)
    with pytest.raises(ApiError) as error:
        await service.create(
            session, AVOGEL, REQUEST, NOW, guardrails=GuardrailsInForce(None, None)
        )
    assert error.value.details["reason"] == "guardrails_unavailable"


async def test_a_high_severity_is_refused(session: AsyncSession) -> None:
    found = await refusals(session, AVOGEL, request(severities=[SignalSeverity.HIGH]))
    assert "severity_not_suppressible" in found


async def test_a_tier0_host_is_refused_from_the_inventory(session: AsyncSession) -> None:
    found = await refusals(session, AVOGEL, request(entities=[DC]))
    assert "tier0_scope" in found


async def test_the_address_of_a_tier0_host_is_refused_too(session: AsyncSession) -> None:
    """FT-090, FT-R2: DC-ZH-01 named by its inventory address is DC-ZH-01 (SG7)."""
    found = await refusals(session, AVOGEL, request(entities=[DC_IP]))
    assert "tier0_scope" in found


async def test_the_address_of_another_host_is_no_tier0_scope(session: AsyncSession) -> None:
    await as_person(session, AVOGEL)
    assert await service.tier0_hosts(session, ["ip:198.51.100.110", PRINTER]) == frozenset()
    assert await service.tier0_hosts(session, [DC_IP, "ip:198.51.100.110"]) == {DC_IP}


async def test_a_cid_home_is_refused(session: AsyncSession) -> None:
    body = REQUEST.model_copy(update={"ticket_id": CID_HOME})
    assert "classification_not_suppressible" in await refusals(session, RKELLER, body)


async def test_a_firewall_request_is_no_home(session: AsyncSession) -> None:
    body = REQUEST.model_copy(update={"ticket_id": FIREWALL})
    assert "creating_ticket_invalid" in await refusals(session, AVOGEL, body)


async def test_an_auditor_never_creates(session: AsyncSession) -> None:
    assert "role_cannot_create" in await refusals(session, AWEBER, REQUEST)


async def _activate(session: AsyncSession, suppression_id: str) -> None:
    """Step 2b's approval, as KNOTS would record it after the last step."""
    await as_system(session)
    await session.execute(
        update(Suppression)
        .where(Suppression.id == suppression_id)
        .values(state=SuppressionState.ACTIVE, starts_at=NOW)
    )


async def test_expiry_ends_a_suppression_on_a_frozen_clock(session: AsyncSession) -> None:
    """Expiry ends a suppression once."""
    await as_person(session, AVOGEL)
    created = await service.create(session, AVOGEL, REQUEST, NOW, guardrails=V1)
    await _activate(session, created.id)
    before = len(await events(session))
    expires = REQUEST.expires_at

    await as_system(session)
    assert await service.expire_due(session, expires - timedelta(microseconds=1)) == []
    assert await service.expire_due(session, expires) == [created.id]
    assert await service.expire_due(session, expires + timedelta(days=1)) == []

    row = await session.scalar(
        select(Suppression)
        .where(Suppression.id == created.id)
        .execution_options(populate_existing=True)
    )
    assert row is not None
    assert row.state is SuppressionState.EXPIRED
    found = (await events(session))[before:]
    assert [(e.event_type, e.actor_id) for e in found] == [("suppression.expired", None)]
    assert found[0].payload["suppressedCount"] == 0
    await assert_one_entry_and_record_each(session, found)


async def test_a_requested_suppression_is_not_expired_it_lapses_in_2b(
    session: AsyncSession,
) -> None:
    await as_person(session, AVOGEL)
    await service.create(session, AVOGEL, REQUEST, NOW, guardrails=V1)
    await as_system(session)
    assert await service.expire_due(session, REQUEST.expires_at + timedelta(days=1)) == []
