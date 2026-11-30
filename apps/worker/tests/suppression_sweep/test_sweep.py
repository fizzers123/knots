"""FT-030 step 2b: the suppressions sweep, the review trigger and the kill switch against a
database, on a frozen clock (ADR 0025 S2, S4, Q3). The merge queue proves these tests.

- expiry, the three-day reminder (once per expiry) and the lapse of an undecided request;
- the daily digest: one ``suppression_match_days`` row and one note per suppression and day,
  with the SHA-256 of the day's match ids;
- the review trigger suspends at once: a high alert on a suppressed host suspends the
  suppression in the transaction that opens the incident, matching stops for it, and the
  same incident never triggers it twice;
- the volume of a day, and a narrowing of the guardrails, suspend too;
- the kill switch: a suspended suppression stops matching within the cache's maximum age.
"""

from collections.abc import Set as AbstractSet
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionMatchOutcome,
    SuppressionOutcome,
    SuppressionState,
    SuppressionWidth,
)
from vibesoar_db.models import (
    Notification,
    OutboxEvent,
    Suppression,
    SuppressionMatch,
    SuppressionMatchDay,
    SuppressionRevision,
    Ticket,
)
from vibesoar_policy.config.detection.active import use_detection
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.config.detection.compiler import (
    baseline_documents,
    compile_baseline,
    compile_detection,
)
from vibesoar_policy.suppressions import MatchSignal
from vibesoar_worker.detection import store
from vibesoar_worker.detection.models import Alert, AlertSeverity, IngestAction
from vibesoar_worker.detection.service import DetectionService, DetectionSettings
from vibesoar_worker.detection.suppressions import OperationalSuppressions, SuppressionSettings
from vibesoar_worker.suppressions import SweepReport, review_on_true_positive, sweep
from vibesoar_worker.suppressions.sweep import digest

Sessions = async_sessionmaker[AsyncSession]
NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
HOME = "SEC-PRB-50991"
HOST = "device:prt-zh-01"
BASELINE = compile_baseline()
V1 = BASELINE.guardrails


class Clock:
    def __init__(self) -> None:
        self.at = 0.0

    def __call__(self) -> float:
        return self.at


async def _system(session: AsyncSession) -> None:
    await store.scope_system(session)


async def add_suppression(
    owner: Sessions,
    sessions: Sessions,
    *,
    number: int = 1,
    state: SuppressionState = SuppressionState.ACTIVE,
    created_at: datetime = NOW,
    expires_at: datetime = NOW + timedelta(days=7),
) -> str:
    """A home ticket of the smoke detection team and one suppression of A. Vogel's printer
    shape (``defender-endpoint`` alerts titled ``Alert da-sup...`` on the printer)."""
    async with owner() as session, session.begin():
        if await session.get(Ticket, HOME) is None:
            session.add(
                Ticket(
                    id=HOME,
                    type="problem",
                    title="Printer discovery reported as a port scan",
                    state="open",
                    priority="low",
                    classification="confidential",
                    assignment_group_id="smoke-soc",
                    created_at=NOW - timedelta(days=2),
                )
            )
    sid = f"SUP-{number}"
    async with sessions() as session, session.begin():
        await _system(session)
        session.add(
            Suppression(
                id=sid,
                state=SuppressionState.REQUESTED,
                ticket_id=HOME,
                created_by="smoke-analyst",
                created_at=created_at,
                source_id="defender-endpoint",
                kinds=["alert"],
                severities=["medium"],
                detection_title_prefix="Alert da-sup",
                entity_ids=[HOST],
                width=SuppressionWidth.ENTITIES,
                outcome=SuppressionOutcome.SUPPRESS,
                reason="Printer discovery every hour, reported as a scan.",
                expires_at=expires_at,
                classification=Classification.CONFIDENTIAL,
                guardrails_version="detection:1",
            )
        )
        await session.flush()
        session.add(
            SuppressionRevision(
                suppression_id=sid,
                revision=1,
                scope={"sourceId": "defender-endpoint"},
                scope_sha256="a" * 64,
                outcome=SuppressionOutcome.SUPPRESS,
                expires_at=expires_at,
                guardrails_version="detection:1",
                requested_by="smoke-analyst",
                requested_at=created_at,
                approval_steps=["peer"],
                requester_roles=["analyst_l1"],
            )
        )
        if state is not SuppressionState.REQUESTED:
            await session.flush()
            await session.execute(
                update(Suppression)
                .where(Suppression.id == sid)
                .values(state=SuppressionState.ACTIVE, starts_at=created_at)
            )
    return sid


async def state_of(sessions: Sessions, sid: str) -> Suppression:
    async with sessions() as session, session.begin():
        await _system(session)
        found = await session.get(Suppression, sid)
        assert found is not None
        return found


async def events(owner: Sessions, kinds: AbstractSet[str] | None = None) -> list[OutboxEvent]:
    async with owner() as session:
        rows = list(await session.scalars(select(OutboxEvent).order_by(OutboxEvent.id)))
    return (
        [e for e in rows if e.aggregate_type == "suppression"]
        if kinds is None
        else [e for e in rows if e.event_type in kinds]
    )


async def run(
    sessions: Sessions, now: datetime, guardrails: SuppressionGuardrails | None = V1
) -> SweepReport:
    async with sessions() as session, session.begin():
        return await sweep(session, now, guardrails)


async def test_expiry_ends_it_on_a_frozen_clock(sessions: Sessions, owner: Sessions) -> None:
    sid = await add_suppression(owner, sessions)
    expires = NOW + timedelta(days=7)
    assert (await run(sessions, expires - timedelta(microseconds=1))).expired == []
    assert (await run(sessions, expires)).expired == [sid]
    assert (await run(sessions, expires + timedelta(days=1))).expired == []
    assert (await state_of(sessions, sid)).state is SuppressionState.EXPIRED
    expired = await events(owner, {"suppression.expired"})
    assert [(e.actor_id, e.payload["ticketId"]) for e in expired] == [(None, HOME)]


async def test_the_reminder_is_sent_three_days_before_once(
    sessions: Sessions, owner: Sessions
) -> None:
    sid = await add_suppression(owner, sessions)
    reminder_at = NOW + timedelta(days=4)
    assert (await run(sessions, reminder_at - timedelta(minutes=1))).reminded == []
    assert (await run(sessions, reminder_at)).reminded == [sid]
    assert (await run(sessions, reminder_at + timedelta(hours=1))).reminded == []
    sent = await events(owner, {"suppression.expiry_reminder"})
    assert len(sent) == 1
    async with owner() as session:
        kinds = list(
            await session.scalars(select(Notification.kind).where(Notification.ticket_id == HOME))
        )
    assert kinds == ["suppression_expiry"]


async def test_a_request_not_decided_within_72_hours_lapses(
    sessions: Sessions, owner: Sessions
) -> None:
    old = await add_suppression(
        owner, sessions, state=SuppressionState.REQUESTED, created_at=NOW - timedelta(hours=73)
    )
    young = await add_suppression(
        owner,
        sessions,
        number=2,
        state=SuppressionState.REQUESTED,
        created_at=NOW - timedelta(hours=71),
    )
    assert (await run(sessions, NOW)).lapsed == [old]
    assert (await state_of(sessions, old)).state is SuppressionState.LAPSED
    assert (await state_of(sessions, young)).state is SuppressionState.REQUESTED
    assert len(await events(owner, {"suppression.lapsed"})) == 1


async def add_matches(sessions: Sessions, sid: str, at: datetime, count: int) -> list[int]:
    async with sessions() as session, session.begin():
        await _system(session)
        rows = [
            SuppressionMatch(
                suppression_id=sid,
                revision=1,
                source_id="defender-endpoint",
                external_id=f"da-sup-{at.isoformat()}-{n}",
                kind=SignalKind.ALERT,
                severity=SignalSeverity.MEDIUM,
                observed_at=at,
                matched_at=at + timedelta(minutes=n),
                entity_ids=[HOST],
                classification=Classification.CONFIDENTIAL,
                outcome=SuppressionMatchOutcome.SUPPRESSED,
            )
            for n in range(count)
        ]
        session.add_all(rows)
        await session.flush()
        return [r.id for r in rows]


async def test_a_day_of_matches_is_noted_once_with_its_digest(
    sessions: Sessions, owner: Sessions
) -> None:
    sid = await add_suppression(owner, sessions)
    ids = await add_matches(sessions, sid, NOW - timedelta(hours=1), 3)
    assert (await run(sessions, NOW)).noted == [], "the day has not ended"
    tomorrow = NOW + timedelta(days=1)
    report = await run(sessions, tomorrow)
    assert report.noted == [(sid, NOW.date())]
    assert (await run(sessions, tomorrow + timedelta(minutes=1))).noted == []
    async with owner() as session:
        (day,) = list(await session.scalars(select(SuppressionMatchDay)))
    assert (day.suppressed, day.digest_sha256) == (3, digest(ids))
    (noted,) = await events(owner, {"suppression.matches_noted"})
    assert (noted.payload["suppressed"], noted.payload["matchIdsSha256"]) == (3, day.digest_sha256)


def _alert(external_id: str, severity: AlertSeverity) -> Alert:
    return Alert(
        provider="defender-endpoint",
        external_id=external_id,
        via="defender-endpoint",
        title=f"Alert {external_id}",
        severity=severity,
        occurred_at=NOW,
        entity_ids=[HOST],
        primary_entity_id=HOST,
    )


async def test_a_high_alert_suspends_the_suppression_at_once_and_matching_stops(
    sessions: Sessions, owner: Sessions
) -> None:
    """Past the cache's maximum age (5 s) every matching cache has dropped it."""
    sid = await add_suppression(owner, sessions)
    await add_matches(sessions, sid, NOW - timedelta(days=2), 2)
    clock = Clock()
    detection = DetectionService(
        sessions,
        ConnectorRegistry(),
        settings=DetectionSettings(),
        now=lambda: NOW,
        suppressions=OperationalSuppressions(
            SuppressionSettings(enabled=True, cache_seconds=5), clock=clock
        ),
    )
    with use_detection(BASELINE):
        outcome = await detection.ingest(_alert("da-sup-high", AlertSeverity.HIGH))
        assert outcome.action is IngestAction.CREATED
        row = await state_of(sessions, sid)
        assert (row.state, row.review_reason) == (
            SuppressionState.SUSPENDED,
            "review_required",
        ), "suspended in the transaction that opened the incident"
        clock.at = 5.0
        later = await detection.ingest(_alert("da-sup-0001", AlertSeverity.MEDIUM))
    assert later.suppression_id is None, "a suspended suppression hides nothing"
    kinds = [e.event_type for e in await events(owner)]
    assert kinds == ["suppression.review_required", "suppression.review_noted"]
    noted = (await events(owner, {"suppression.review_noted"}))[0]
    assert (noted.payload["ticketId"], noted.payload["hiddenOnEntities"]) == (
        outcome.ticket_id,
        2,
    )


async def test_one_incident_triggers_a_suppressions_review_once(
    sessions: Sessions, owner: Sessions
) -> None:
    """After the first review a SOC lead resumes the suppression."""
    sid = await add_suppression(owner, sessions)
    with use_detection(BASELINE):
        async with sessions() as session, session.begin():
            await _system(session)
            first = await review_on_true_positive(
                session, entity_refs=[HOST], trigger_ref="ticket:SEC-INC-50001", now=NOW
            )
        assert first == [sid]
        async with sessions() as session, session.begin():
            await _system(session)
            await session.execute(
                update(Suppression)
                .where(Suppression.id == sid)
                .values(state=SuppressionState.ACTIVE, review_reason=None)
            )
        async with sessions() as session, session.begin():
            await _system(session)
            again = await review_on_true_positive(
                session, entity_refs=[HOST], trigger_ref="ticket:SEC-INC-50001", now=NOW
            )
            canary = await review_on_true_positive(
                session,
                entity_refs=[HOST],
                trigger_ref="ticket:SEC-INC-50002",
                now=NOW,
                testing=True,
            )
    assert (again, canary) == ([], [])
    assert (await state_of(sessions, sid)).state is SuppressionState.ACTIVE


async def test_more_matches_a_day_than_the_limit_suspends_for_review(
    sessions: Sessions, owner: Sessions
) -> None:
    files = baseline_documents()
    files["guardrails"] = (
        files["guardrails"]
        .decode()
        .replace("volumeReviewPerDay: 5000", "volumeReviewPerDay: 3")
        .encode()
    )
    low = compile_detection(files).guardrails
    sid = await add_suppression(owner, sessions)
    await add_matches(sessions, sid, NOW.replace(hour=1), 4)
    assert (await run(sessions, NOW, low)).reviewed == [sid]
    assert (await state_of(sessions, sid)).state is SuppressionState.SUSPENDED


async def test_a_narrowing_suspends_what_no_longer_fits(
    sessions: Sessions, owner: Sessions
) -> None:
    files = baseline_documents()
    files["guardrails"] = (
        files["guardrails"]
        .decode()
        .replace(
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 3 }",
        )
        .encode()
    )
    narrowed = compile_detection(files).guardrails
    sid = await add_suppression(owner, sessions)
    assert (await run(sessions, NOW, V1)).suspended == []
    assert (await run(sessions, NOW, narrowed)).suspended == [sid]
    row = await state_of(sessions, sid)
    assert (row.state, row.review_reason) == (SuppressionState.SUSPENDED, "guardrails_changed")
    (event,) = await events(owner, {"suppression.suspended"})
    assert event.payload["reasons"] == ["scope_too_wide_for_role"]


async def test_a_suspension_stops_matching_within_the_caches_maximum_age(
    sessions: Sessions, owner: Sessions
) -> None:
    """The suppression is suspended as ``suspendAllSuppressions`` does; the clock then
    reaches the cache's maximum age (``VIBESOAR_SUPPRESSIONS_CACHE_SECONDS``)."""
    sid = await add_suppression(owner, sessions)
    clock = Clock()
    matching = OperationalSuppressions(
        SuppressionSettings(enabled=True, cache_seconds=5), clock=clock
    )
    signal = MatchSignal(
        source_id="defender-endpoint",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.MEDIUM,
        title="Alert da-sup-0007",
        classification=Classification.CONFIDENTIAL,
        entity_ids=(HOST,),
    )

    async def decided() -> str | None:
        async with sessions() as session, session.begin():
            await _system(session)
            found = await matching.decide(session, signal, NOW)
        return None if found is None else found.found.suppression_id

    with use_detection(BASELINE):
        assert await decided() == sid
        async with sessions() as session, session.begin():
            await _system(session)
            await session.execute(
                update(Suppression)
                .where(Suppression.id == sid)
                .values(state=SuppressionState.SUSPENDED, review_reason="suspended_all")
            )
        clock.at = 5.0
        assert await decided() is None
    async with owner() as session:
        assert await session.scalar(select(func.count()).select_from(SuppressionMatch)) == 0


async def test_switched_off_nothing_matches(sessions: Sessions, owner: Sessions) -> None:
    await add_suppression(owner, sessions)
    matching = OperationalSuppressions(SuppressionSettings(enabled=False, cache_seconds=5))
    with use_detection(BASELINE):
        assert not matching.may_match("defender-endpoint")
