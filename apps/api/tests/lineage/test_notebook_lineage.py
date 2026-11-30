"""The lineage on notebooks (NB-024, ADR 0021 sections 3 and 4, ND3, ND8).

The rows are written as the worker writes them on notebooks: the broker's seals through
``vibesoar_layers.sealing.BronzeSealWriter`` (step ``intake`` for a read, ``request`` for a
requests notebook's fetch), the outcomes through ``record_outcomes``, the cited ids in
``context_sections.bronze_refs`` (migration 0028). Every request runs as ``app_rw`` in the
caller's scope, as in the other lineage tests.
"""

import uuid
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta

import httpx
from pydantic import JsonValue
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_api.lineage.bronze import seal_id
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext, SealReceipt
from vibesoar_contracts.enums import Classification, ContextSectionKind, ContextStatus
from vibesoar_contracts.layers import BronzeOutcome, BronzeState, BronzeStep, Lineage
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_layers.seals import seal_hour
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.store import signal_id

from .conftest import HR_VALUE, INCIDENT, LEAK_TITLE, LEAK_VALUE, NOW, by_key

SOURCE = "defender-xdr"
REQUESTS_SOURCE = "defender-endpoint"
EVENT = "da-nb024-intake"
ALERT = "da-nb024-alert"
ALERT_KEY = f"{SOURCE}:{ALERT}"
MACHINE = "machine-nb024"
PAYLOAD: dict[str, JsonValue] = {
    "id": EVENT,
    "title": LEAK_TITLE,
    "user": {"mail": LEAK_VALUE, "uebaHr": {"note": HR_VALUE}},
}


def writer(clock: Callable[[], datetime] | None = None) -> BronzeSealWriter:
    return BronzeSealWriter(
        async_sessionmaker(), item_id=signal_id, settings=BronzeSettings(), clock=clock
    )


def candidate(transport_id: str | None, payload: dict[str, JsonValue]) -> SealCandidate:
    return SealCandidate(
        event_kind="alert" if transport_id is not None else "record",
        occurred_at=NOW - timedelta(hours=1) if transport_id is not None else None,
        size=len(str(payload)),
        transport_id=transport_id,
        entity_ids=("device:laptop-zh-0412",) if transport_id is not None else (),
        payload=payload,
    )


async def seal(
    session: AsyncSession,
    source: str,
    request: str,
    step: BronzeStep,
    candidates: Sequence[SealCandidate],
    *,
    at: datetime | None = None,
) -> list[SealReceipt]:
    """As the broker: system scope, app_rw, back to the caller's scope afterwards."""
    await apply_system_scope(session)
    receipts, _ = await writer(None if at is None else lambda: at).write(
        session, SealContext(source, request, step, connector_version=3), candidates
    )
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    return receipts


async def system(session: AsyncSession, *rows: db.Base) -> None:
    await apply_system_scope(session)
    session.add_all(rows)
    await session.flush()
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


def linked_signal(sid: uuid.UUID, external_id: str, received_at: datetime) -> db.Signal:
    return db.Signal(
        id=sid,
        source_id=SOURCE,
        external_id=external_id,
        kind=SignalKind.ALERT,
        severity=SignalSeverity.HIGH,
        title=LEAK_TITLE,
        observed_at=received_at - timedelta(seconds=30),
        received_at=received_at,
        entity_refs=["device:laptop-zh-0412"],
        ticket_id=INCIDENT,
        disposition=SignalDisposition.CORRELATED,
        classification=Classification.CONFIDENTIAL,
    )


async def outcomes(session: AsyncSession, *items: ItemOutcome) -> None:
    await apply_system_scope(session)
    assert await record_outcomes(session, items) == len(items)
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def lineage(client: httpx.AsyncClient) -> tuple[Lineage, str]:
    response = await client.get(f"/tickets/{INCIDENT}/lineage")
    assert response.status_code == 200, response.text
    return Lineage.model_validate(response.json()), response.text


def test_the_seal_id_is_the_workers_signal_id() -> None:
    assert seal_id(SOURCE, EVENT) == signal_id(SOURCE, EVENT)
    assert seal_id(SOURCE, f"alert:{ALERT}") == signal_id(SOURCE, f"alert:{ALERT}")


async def test_a_sealed_item_awaits_its_outcome_then_shows_it(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    [receipt] = await seal(
        session, SOURCE, "alerts", BronzeStep.INTAKE, [candidate(EVENT, PAYLOAD)]
    )
    assert receipt.item_id == signal_id(SOURCE, EVENT)
    await system(session, linked_signal(receipt.item_id, EVENT, receipt.received_at))

    found, _ = await lineage(client)
    [signal] = [s for s in found.signals if s.signal_id == str(receipt.item_id)]
    assert signal.bronze.state is BronzeState.AWAITING_OUTCOME
    assert signal.bronze.item is not None
    assert (signal.bronze.item.step, signal.bronze.item.outcome) == (BronzeStep.INTAKE, None)
    assert signal.bronze.retained_until is not None

    await outcomes(
        session,
        ItemOutcome(
            receipt.received_at,
            receipt.item_id,
            BronzeOutcome.EMITTED,
            BronzeStep.FLOW,
            flow_id=SOURCE,
            flow_version=3,
        ),
    )
    found, _ = await lineage(client)
    [signal] = [s for s in found.signals if s.signal_id == str(receipt.item_id)]
    assert signal.bronze.state is BronzeState.RECORDED
    assert signal.bronze.item is not None
    assert (signal.bronze.item.outcome, signal.bronze.item.step) == (
        BronzeOutcome.EMITTED,
        BronzeStep.FLOW,
    )


async def test_an_alert_read_through_a_notebook_is_found_by_its_seal(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    """The alert's signal has the id ``record_alert_signal`` gives it."""
    [receipt] = await seal(
        session, SOURCE, "alerts", BronzeStep.INTAKE, [candidate(ALERT, {**PAYLOAD, "id": ALERT})]
    )
    alert_signal = signal_id(SOURCE, f"alert:{ALERT}")
    await system(
        session,
        linked_signal(alert_signal, ALERT, receipt.received_at),
        db.OutboxEvent(
            event_type="detection.alert_attached",
            aggregate_type="ticket",
            aggregate_id=INCIDENT,
            actor_id="vibesoar",
            payload={
                "alertKey": ALERT_KEY,
                "alertProvider": SOURCE,
                "alertId": ALERT,
                "connectorId": SOURCE,
            },
            activity_processed_at=NOW,
            audit_processed_at=NOW,
        ),
    )
    found, _ = await lineage(client)
    [alert] = [a for a in found.alerts if a.alert_key == ALERT_KEY]
    assert alert.bronze.state is BronzeState.NOT_RECORDED, "no outcome yet: not detection's"

    await outcomes(
        session,
        ItemOutcome(
            receipt.received_at,
            receipt.item_id,
            BronzeOutcome.EMITTED,
            BronzeStep.BUILTIN_DETECTION,
        ),
    )
    found, _ = await lineage(client)
    [alert] = [a for a in found.alerts if a.alert_key == ALERT_KEY]
    assert alert.bronze.state is BronzeState.RECORDED
    assert alert.bronze.item is not None
    assert alert.bronze.item.id == str(receipt.item_id)
    assert alert.bronze.item.step is BronzeStep.BUILTIN_DETECTION
    [signal] = [s for s in found.signals if s.signal_id == str(alert_signal)]
    assert signal.bronze.state is BronzeState.RECORDED
    assert signal.bronze.item is not None
    assert signal.bronze.item.id == str(receipt.item_id)
    assert not signal.raw_viewable, "the raw view opens the signal's own item only"


async def test_a_context_section_lists_its_sealed_items_ids_and_states_only(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    """The expired item's hour is one in which Bronze counted sentinel."""
    earlier = (NOW - timedelta(hours=3)).replace(minute=10)
    sealed_hour = await seal(
        session,
        REQUESTS_SOURCE,
        "machines",
        BronzeStep.REQUEST,
        [candidate(None, {"id": MACHINE, "owner": LEAK_VALUE})],
        at=earlier,
    )
    await apply_system_scope(session)
    await seal_hour(session, REQUESTS_SOURCE, earlier.replace(minute=0), now=NOW)
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    open_hour = await seal(
        session,
        REQUESTS_SOURCE,
        "machines",
        BronzeStep.REQUEST,
        [candidate(None, {"id": f"{MACHINE}-2", "title": LEAK_TITLE})],
    )
    missing = uuid.uuid5(uuid.NAMESPACE_URL, "test:lineage:nb024:purged")
    cited = [sealed_hour[0].item_id, open_hour[0].item_id, missing]
    expired_at = by_key("expired").received_at
    await apply_system_scope(session)
    await session.execute(
        update(db.ContextSection)
        .where(
            db.ContextSection.ticket_id == INCIDENT,
            db.ContextSection.kind == ContextSectionKind.ENDPOINT,
        )
        .values(source=REQUESTS_SOURCE, bronze_refs=cited)
    )
    session.add(
        db.ContextSection(
            ticket_id=INCIDENT,
            kind=ContextSectionKind.IDENTITY_RISK,
            status=ContextStatus.OK,
            source="sentinel",
            fetched_at=expired_at,
            data={"risk": LEAK_VALUE},
            bronze_refs=[missing],
        )
    )
    await session.flush()
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))

    found, body = await lineage(client)
    sections = {c.kind: c for c in found.context}
    endpoint = sections[ContextSectionKind.ENDPOINT]
    assert [(r.id, r.state) for r in endpoint.bronze_refs] == [
        (str(cited[0]), BronzeState.SEALED),
        (str(cited[1]), BronzeState.RECORDED),
        (str(missing), BronzeState.NOT_RECORDED),
    ]
    assert [(r.id, r.state) for r in sections[ContextSectionKind.IDENTITY_RISK].bronze_refs] == [
        (str(missing), BronzeState.EXPIRED_BEFORE_LINK)
    ]
    for value in (LEAK_TITLE, LEAK_VALUE, HR_VALUE, MACHINE, "owner", "machines"):
        assert value not in body
    for ref in [r for c in found.context for r in c.bronze_refs]:
        assert set(ref.model_dump(by_alias=True)) == {"id", "state"}


async def test_no_lineage_answer_carries_a_payload(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    """A walk over every field of the answer with every notebook state present."""
    [intake] = await seal(session, SOURCE, "alerts", BronzeStep.INTAKE, [candidate(EVENT, PAYLOAD)])
    await system(session, linked_signal(intake.item_id, EVENT, intake.received_at))
    [request] = await seal(
        session,
        REQUESTS_SOURCE,
        "machines",
        BronzeStep.REQUEST,
        [candidate(None, {"id": MACHINE, "owner": LEAK_VALUE})],
    )
    await apply_system_scope(session)
    await session.execute(
        update(db.ContextSection)
        .where(db.ContextSection.ticket_id == INCIDENT)
        .values(bronze_refs=[request.item_id])
    )
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    response = await client.get(f"/tickets/{INCIDENT}/lineage")
    assert response.status_code == 200

    leaks = (LEAK_TITLE, LEAK_VALUE, HR_VALUE, MACHINE, "LAPTOP-ZH-0412", "203.0.113.47")

    def walk(value: object, path: str) -> None:
        if isinstance(value, dict):
            assert "payload" not in value, path
            assert "data" not in value, path
            assert "message" not in value, path
            for key, item in value.items():
                walk(item, f"{path}.{key}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, f"{path}[{index}]")
        elif isinstance(value, str):
            assert not any(leak in value for leak in leaks), path

    walk(response.json(), "$")


async def test_the_raw_view_of_a_sealed_item_shows_its_outcome_from_bronze_outcomes(
    session: AsyncSession, client: httpx.AsyncClient
) -> None:
    """Slot 4 (NB-024): the raw view of a broker row answered 500, because the row itself
    has no outcome (ND3). It reads the outcome under the item's raw-view policy."""
    [receipt] = await seal(
        session, SOURCE, "alerts", BronzeStep.INTAKE, [candidate(EVENT, PAYLOAD)]
    )
    await system(session, linked_signal(receipt.item_id, EVENT, receipt.received_at))

    awaiting = await client.get(f"/signals/{receipt.item_id}/raw")
    assert awaiting.status_code == 200, awaiting.text
    meta = awaiting.json()["meta"]
    assert (meta["state"], meta.get("outcome"), meta["step"]) == (
        "awaiting_outcome",
        None,
        "intake",
    )

    await outcomes(
        session,
        ItemOutcome(
            receipt.received_at,
            receipt.item_id,
            BronzeOutcome.EMITTED,
            BronzeStep.FLOW,
            flow_id=SOURCE,
            flow_version=3,
        ),
    )
    decided = await client.get(f"/signals/{receipt.item_id}/raw")
    assert decided.status_code == 200, decided.text
    meta = decided.json()["meta"]
    assert (meta["state"], meta["outcome"], meta["step"], meta["flowVersion"]) == (
        "recorded",
        "emitted",
        "flow",
        3,
    )
    assert decided.json()["hashVerified"] is True
