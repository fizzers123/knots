"""The reads of Admin → Layers: who may read, and that readers see counts only.

The tests from the Bronze budget on are LY-040's, for the threat rows LY-T8 and LY-T11.
"""

from datetime import timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import BronzeOutcome, BronzeStats, BronzeStep, LayerStatus
from vibesoar_layers.bronze import BronzeItem, BronzeWriter

from .conftest import NOW, Caller, system, unscoped

LEAK = "MARKER-LAYERS-VALUE jana.meier@privatbank.example"
"""A payload value no read may ever show."""


async def _bronze(session: AsyncSession, source: str, count: int) -> None:
    import uuid

    await system(session)
    try:
        await BronzeWriter().write(
            session,
            [
                BronzeItem(
                    id=uuid.uuid4(),
                    source_id=source,
                    event_kind="alert",
                    occurred_at=NOW - timedelta(hours=2),
                    received_at=NOW - timedelta(hours=1),
                    outcome=BronzeOutcome.EMITTED if n else BronzeOutcome.IGNORED,
                    step=BronzeStep.BUILTIN,
                    transport_id=f"MARKER-TRANSPORT-{n}",
                    payload={"title": LEAK, "n": n},
                    entity_ids=("user:jana.meier@privatbank.example",),
                )
                for n in range(count)
            ],
        )
        await session.flush()
    finally:
        await unscoped(session)
    await session.execute(text("SELECT 1"))


async def test_readers_see_counts_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _bronze(session, "sentinel", 3)
    for who in ("admin1", "slead", "aweber"):
        caller.use(who)
        status = await client.get("/layers")
        assert status.status_code == 200, status.text
        parsed = LayerStatus.model_validate(status.json())
        sentinel = next(s for s in parsed.sources if s.source_id == "sentinel")
        assert (sentinel.bronze_items, sentinel.silver_signals, sentinel.ignored) == (3, 2, 1)
        assert sentinel.classification.value == "confidential"
        assert [b.id for b in parsed.backends] == ["builtin"]
        stats = await client.get(
            "/layers/bronze/stats",
            params={
                "from": (NOW - timedelta(days=1)).isoformat(),
                "to": (NOW + timedelta(hours=1)).isoformat(),
                "sourceId": "sentinel",
            },
        )
        assert stats.status_code == 200, stats.text
        assert sum(d.items for d in BronzeStats.model_validate(stats.json()).days) == 3
        builtin = await client.get("/layers/backends/builtin")
        assert builtin.status_code == 200
        for response in (status, stats, builtin):
            assert "MARKER" not in response.text
            assert "jana.meier" not in response.text


async def test_people_without_layers_read_are_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for who in ("rkeller", "sbrunner"):
        caller.use(who)
        for path in ("/layers", "/layers/backends", "/layers/backends/builtin"):
            response = await client.get(path)
            assert response.status_code == 403, (who, path)
            assert response.json()["details"]["reason"] == "no_rule"


async def test_an_unknown_backend_is_not_found(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("aweber")
    assert (await client.get("/layers/backends/nolake")).status_code == 404


async def test_the_stats_window_is_bounded(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("slead")
    response = await client.get(
        "/layers/bronze/stats",
        params={"from": (NOW - timedelta(days=100)).isoformat(), "to": NOW.isoformat()},
    )
    assert response.status_code == 422


INCIDENT = "SEC-INC-48213"


async def _budget_and_gaps(session: AsyncSession, source: str, *, dropped: int, gaps: int) -> None:
    """``dropped`` Bronze items of ``source`` past the day's byte budget (metadata and hash
    only), and ``gaps`` rows purged locally before they were shipped, as the writer and the
    purge count them (``bronze_counters``)."""
    import uuid

    from vibesoar_db import models as db
    from vibesoar_layers.bronze import hour_of
    from vibesoar_layers.settings import BronzeSettings

    received = NOW - timedelta(hours=1)
    writer = BronzeWriter(BronzeSettings())
    session.add(
        db.BronzeCounter(
            source_id=source, hour=hour_of(received), stored=0, bytes=writer.budget, gaps=gaps
        )
    )
    await session.flush()
    await system(session)
    try:
        report = await writer.write(
            session,
            [
                BronzeItem(
                    id=uuid.uuid4(),
                    source_id=source,
                    event_kind="alert",
                    occurred_at=received - timedelta(minutes=5),
                    received_at=received,
                    outcome=BronzeOutcome.EMITTED,
                    step=BronzeStep.BUILTIN,
                    transport_id=f"MARKER-BUDGET-{n}",
                    payload={"title": LEAK, "n": n},
                )
                for n in range(dropped)
            ],
        )
        assert report.dropped_budget == dropped
        await session.flush()
    finally:
        await unscoped(session)


async def test_budget_drops_and_gaps_are_shown_as_counts(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """LY-T8: every drop is counted and shown on Admin → Layers, per source (budget) and
    per backend, source and day (gaps), counts only."""
    from .test_activation import BASE, activate, activation, ready

    await _budget_and_gaps(session, "sentinel", dropped=2, gaps=4)
    report_id, approval_id = await ready(client, caller)
    activated = await activate(client, caller, activation(report_id, approval_id))
    assert activated.status_code == 200, activated.text

    for who in ("admin1", "slead", "aweber"):
        caller.use(who)
        status = await client.get("/layers")
        assert status.status_code == 200, status.text
        parsed = LayerStatus.model_validate(status.json())
        sentinel = next(s for s in parsed.sources if s.source_id == "sentinel")
        assert (sentinel.bronze_items, sentinel.dropped_budget) == (2, 2)
        assert [(g.backend_id, g.source_id, g.count) for g in parsed.gaps] == [
            (BASE.rsplit("/", 1)[1], "sentinel", 4)
        ]
        stats = await client.get(
            "/layers/bronze/stats",
            params={
                "from": (NOW - timedelta(days=1)).isoformat(),
                "to": (NOW + timedelta(hours=1)).isoformat(),
                "sourceId": "sentinel",
            },
        )
        assert stats.status_code == 200, stats.text
        days = BronzeStats.model_validate(stats.json()).days
        assert sum(d.dropped_budget for d in days) == 2
        detail = await client.get(BASE)
        assert detail.status_code == 200, detail.text
        [shipping] = [s for s in detail.json()["shipping"] if s["sourceId"] == "sentinel"]
        assert shipping["gaps"] == 4
        for response in (status, stats, detail):
            assert "MARKER" not in response.text
            assert "jana.meier" not in response.text


async def test_people_without_layers_read_are_refused_the_bronze_stats(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    params = {"from": (NOW - timedelta(days=1)).isoformat(), "to": NOW.isoformat()}
    for who in ("rkeller", "sbrunner", "hfrei"):
        caller.use(who)
        response = await client.get("/layers/bronze/stats", params=params)
        assert response.status_code == 403, who
        assert response.json()["details"]["reason"] == "no_rule"


async def test_layer_reads_carry_no_work_item_or_signal_id(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """LY-T11: a signal linked to a work item, and its Bronze item (the same id): admins,
    SOC leads and auditors see counts per source, never the work item's or the signal's id.
    The work item and its signal are written as the owner (reference data), the Bronze item
    as the intake writes it (``app_rw``, system scope)."""
    import uuid

    from vibesoar_contracts.enums import Capability, Classification, Priority, TicketType
    from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
    from vibesoar_db import models as db

    signal = uuid.uuid4()
    received = NOW - timedelta(hours=1)

    await session.execute(text("RESET ROLE"))
    try:
        session.add(db.AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION))
        await session.flush()
        session.add(
            db.Ticket(
                id=INCIDENT,
                type=TicketType.INCIDENT,
                title=LEAK,
                state="contained",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                created_at=received - timedelta(minutes=10),
            )
        )
        await session.flush()
        session.add(
            db.Signal(
                id=signal,
                source_id="defender-xdr",
                external_id="MARKER-EXTERNAL-1",
                kind=SignalKind.ALERT,
                severity=SignalSeverity.HIGH,
                title=LEAK,
                observed_at=received - timedelta(seconds=30),
                received_at=received,
                entity_refs=["device:laptop-zh-0412"],
                ticket_id=INCIDENT,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            )
        )
        await session.flush()
    finally:
        await session.execute(text("SET LOCAL ROLE app_rw"))
    await system(session)
    try:
        await BronzeWriter().write(
            session,
            [
                BronzeItem(
                    id=signal,
                    source_id="defender-xdr",
                    event_kind="alert",
                    occurred_at=received - timedelta(seconds=30),
                    received_at=received,
                    outcome=BronzeOutcome.EMITTED,
                    step=BronzeStep.BUILTIN,
                    transport_id="MARKER-TRANSPORT-LINKED",
                    payload={"title": LEAK},
                )
            ],
        )
        await session.flush()
    finally:
        await unscoped(session)

    forbidden = (INCIDENT, str(signal), signal.hex, "MARKER", "jana.meier")
    for who in ("admin1", "slead", "aweber"):
        caller.use(who)
        status = await client.get("/layers")
        assert status.status_code == 200, status.text
        xdr = next(
            s
            for s in LayerStatus.model_validate(status.json()).sources
            if s.source_id == "defender-xdr"
        )
        assert xdr.bronze_items == 1, "the linked item is counted"
        stats = await client.get(
            "/layers/bronze/stats",
            params={
                "from": (NOW - timedelta(days=1)).isoformat(),
                "to": (NOW + timedelta(hours=1)).isoformat(),
            },
        )
        assert stats.status_code == 200, stats.text
        backends = await client.get("/layers/backends")
        builtin = await client.get("/layers/backends/builtin")
        for response in (status, stats, backends, builtin):
            assert response.status_code == 200, response.text
            for value in forbidden:
                assert value not in response.text, (who, response.url.path)


async def test_a_source_bronze_never_records_is_reported_as_not_recorded(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """LY-040 (found by the e2e run): ``portal`` has no Bronze rows by design (LAYERS L4),
    so Admin → Flows' Bronze band said "No counts reported" instead of "Not recorded in
    Bronze". Every excluded source is listed with ``bronzeEnabled: false`` and no items."""
    await _bronze(session, "sentinel", 1)
    caller.use("admin1")
    response = await client.get("/layers")
    assert response.status_code == 200, response.text
    sources = {s.source_id: s for s in LayerStatus.model_validate(response.json()).sources}
    assert sources["sentinel"].bronze_enabled is True
    portal = sources["portal"]
    assert portal.bronze_enabled is False
    assert (portal.bronze_items, portal.bronze_bytes, portal.silver_signals) == (0, 0, 0)
