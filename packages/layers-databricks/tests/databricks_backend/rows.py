"""Synthetic, fictional Bronze items for the backend tests: a documentation address, an
``.example`` mailbox, and a marker that must never appear in a log line or a message."""

import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Final

from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import BronzeItem, BronzeWriter
from vibesoar_layers.seals import seal_hour
from vibesoar_layers.settings import BronzeSettings

from .conftest import Sessions

MARKER: Final = "LY031-PAYLOAD-MARKER"
PERSON: Final = "ly031.person@corp.example"


def items(
    source: str,
    at: datetime,
    count: int,
    *,
    testing: bool = False,
    padding: int = 0,
) -> list[BronzeItem]:
    return [
        BronzeItem(
            id=uuid.uuid4(),
            source_id=source,
            event_kind="alert",
            occurred_at=at - timedelta(minutes=1),
            received_at=at,
            outcome=BronzeOutcome.EMITTED,
            step=BronzeStep.BUILTIN,
            transport_id=f"LY031-TRANSPORT-{uuid.uuid4().hex[:12]}",
            payload={
                "title": f"{MARKER} {n}",
                "user": {"mail": PERSON},
                "ip": "198.51.100.23",
                "pad": "x" * padding,
            },
            entity_ids=(f"user:{PERSON}", "ip:198.51.100.23"),
            connector_version=1,
            request_name="alerts",
            testing=testing,
        )
        for n in range(count)
    ]


async def record(sessions: Sessions, batch: Sequence[BronzeItem]) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await BronzeWriter(BronzeSettings()).write(session, batch)


async def seal(sessions: Sessions, source: str, hour: datetime) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await seal_hour(session, source, hour)
