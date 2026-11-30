"""NB-024: Admin → Layers on notebooks. The broker seals intake items before their outcome
exists (ND3) and seals a requests notebook's answers (ND8) that never get one: ``GET
/layers`` and the Bronze stats answer, the requests count nowhere, and the items awaiting
their outcome are counted as such (``awaitingOutcome``)."""

from datetime import timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_contracts.layers import BronzeStats, BronzeStep, LayerStatus
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.store import signal_id

from .conftest import NOW, Caller, system, unscoped


async def _seal(session: AsyncSession, step: BronzeStep, count: int, prefix: str) -> None:
    await system(session)
    try:
        writer = BronzeSealWriter(
            async_sessionmaker(),
            item_id=signal_id,
            settings=BronzeSettings(),
            clock=lambda: NOW - timedelta(hours=1),
        )
        await writer.write(
            session,
            SealContext("fortianalyzer", "alerts", step, connector_version=1),
            [
                SealCandidate(
                    event_kind="alert",
                    occurred_at=NOW - timedelta(hours=2) if step is BronzeStep.INTAKE else None,
                    size=20,
                    transport_id=f"{prefix}-{n}" if step is BronzeStep.INTAKE else None,
                    payload={"id": f"{prefix}-{n}"},
                )
                for n in range(count)
            ],
        )
        await session.flush()
    finally:
        await unscoped(session)
    await session.execute(text("SELECT 1"))


async def test_items_awaiting_their_outcome_are_counted_and_requests_are_not(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _seal(session, BronzeStep.INTAKE, 2, "fa-await")
    await _seal(session, BronzeStep.REQUEST, 3, "fa-request")
    caller.use("admin1")
    status = await client.get("/layers")
    assert status.status_code == 200, status.text
    LayerStatus.model_validate(status.json())
    stats = await client.get(
        "/layers/bronze/stats",
        params={
            "from": (NOW - timedelta(days=1)).isoformat(),
            "to": (NOW + timedelta(hours=1)).isoformat(),
            "sourceId": "fortianalyzer",
        },
    )
    assert stats.status_code == 200, stats.text
    [day] = BronzeStats.model_validate(stats.json()).days
    assert (day.items, day.awaiting_outcome, day.emitted) == (2, 2, 0)
