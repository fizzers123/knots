"""Sealing (ND3, NB-012): with a ``Sealer``, every item of every page is handed to the
sink after the envelope split and the transport checks, and nothing reaches the caller
before the sink confirmed every item. A failing sink fails the call with ``seal_failed``
and delivers nothing. Without a sealer nothing changes, request for request.

The "channel" is what a caller hands the delivered items to (NB-014's kernel channel,
NB-021's intake): a spy that records, for each item it receives, how many items the sink
had confirmed by then. :class:`ReturnsBeforeSealing` is the broker these tests must catch:
it hands the items back while the sink is still writing.
"""

import asyncio
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid5

import httpx
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider, PermanentConnectorError
from vibesoar_connector_sdk.broker import (
    DeclarativeConnector,
    SealCandidate,
    SealContext,
    Sealer,
    SealFailedError,
    SealReceipt,
    SealState,
    TransportReject,
)
from vibesoar_connector_sdk.broker.seal import (
    MAX_DEPTH,
    event_candidate,
    payload_size,
    transport_reject,
)
from vibesoar_connector_sdk.models import ConnectorEvent
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.layers import MAX_ITEM_BYTES, TRANSPORT_REJECTS, BronzeStep
from vibesoar_contracts.notebooks import NotebookRefusal

from .conftest import (
    ENTITY_KEY,
    EVENT_RECORD,
    PAYLOAD_VALUE,
    Product,
    alerts_request,
    broker,
    endpoint_definition,
    tpl,
    xdr_definition,
)

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
SEALED_AT = datetime(2026, 10, 28, 9, 0, 5, tzinfo=UTC)


def event(number: int, **extra: JsonValue) -> dict[str, JsonValue]:
    return {
        "title": PAYLOAD_VALUE,
        **extra,
        "@knots.event": {
            "id": f"e-{number}",
            "kind": "alert",
            "occurredAt": AT.isoformat(),
            "entityIds": [f"device:{ENTITY_KEY}"],
        },
    }


def pages(*bodies: list[dict[str, JsonValue]]) -> list[httpx.Response]:
    """One answer per page, each but the last with a next link."""
    link = "/graph/defender-xdr/v1.0/security/alerts_v2?since=x&skip={n}&top=500"
    answers: list[httpx.Response] = []
    for index, items in enumerate(bodies):
        body: dict[str, JsonValue] = {"value": list(items)}
        if index < len(bodies) - 1:
            body["@odata.nextLink"] = link.format(n=index + 1)
        answers.append(httpx.Response(200, json=body))
    return answers


@dataclass
class RecordingSink:
    """Confirms every candidate after a pause, so a broker that does not wait is seen."""

    fail: bool = False
    receipts: str = "all"
    calls: list[tuple[SealContext, tuple[SealCandidate, ...]]] = field(default_factory=list)
    written: int = 0

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        await asyncio.sleep(0.01)
        if self.fail:
            raise ConnectionError("database unavailable")
        self.calls.append((context, tuple(candidates)))
        self.written += len(candidates)
        receipts = [receipt(context, c) for c in candidates]
        if self.receipts == "short":
            return receipts[:-1]
        if self.receipts == "reject_unmarked":
            return [replace_state(r, SealState.STORED) for r in receipts]
        return receipts


def replace_state(value: SealReceipt, state: SealState) -> SealReceipt:
    return SealReceipt(value.item_id, value.received_at, value.sha256, value.size, state)


def receipt(context: SealContext, candidate: SealCandidate) -> SealReceipt:
    sha = hashlib.sha256(repr(sorted(candidate.payload.items())).encode()).hexdigest()
    key = candidate.transport_id or f"sha256:{sha}"
    return SealReceipt(
        item_id=uuid5(NAMESPACE_URL, f"{context.source_id}\n{key}"),
        received_at=SEALED_AT,
        sha256=sha,
        size=candidate.size,
        state=SealState.REJECTED if candidate.reject is not None else SealState.STORED,
    )


class ReturnsBeforeSealing(Sealer):
    """The broker the acceptance criteria must catch: it starts the write and returns."""

    def __init__(self, sink: RecordingSink) -> None:
        super().__init__(sink)
        self.sink = sink

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> tuple[SealReceipt, ...]:
        task = asyncio.ensure_future(self.sink.seal(context, candidates))
        self.pending.append(task)
        return tuple(receipt(context, c) for c in candidates)

    pending: list["asyncio.Future[Sequence[SealReceipt]]"] = []  # noqa: RUF012 - test only


@dataclass
class ChannelSpy:
    """Where the delivered items go: notes how many items the sink had confirmed."""

    sink: RecordingSink
    seen: list[tuple[str, int]] = field(default_factory=list)

    async def deliver(self, events: Sequence[ConnectorEvent]) -> None:
        for item in events:
            self.seen.append((item.id, self.sink.written))
            await asyncio.sleep(0)


def sealed_connector(
    definition: CompiledDefinition,
    provider: DevFileSecretsProvider,
    product: Product,
    sealer: Sealer,
) -> DeclarativeConnector:
    proven = frozenset({"query", "action"} & set(definition.requests))
    return DeclarativeConnector(
        definition, broker(definition, provider, product, proven=proven), sealer=sealer
    )


async def seals_before_delivery(
    provider: DevFileSecretsProvider, make: type[Sealer]
) -> tuple[bool, ChannelSpy]:
    """Two pages of 3 and 2 items through the sealer into the channel: True when every
    item of every page was confirmed before the first item reached the channel."""
    sink = RecordingSink()
    product = Product(*pages([event(1), event(2), event(3)], [event(4), event(5)]))
    spy = ChannelSpy(sink)
    connector = sealed_connector(xdr_definition(), provider, product, make(sink))
    await spy.deliver(await connector.fetch_events(AT))
    return bool(spy.seen) and all(written == 5 for _, written in spy.seen), spy


async def delivers_nothing_when_the_sink_fails(
    provider: DevFileSecretsProvider, make: type[Sealer]
) -> tuple[bool, ChannelSpy]:
    sink = RecordingSink(fail=True)
    product = Product(*pages([event(1), event(2)], [event(3)]))
    spy = ChannelSpy(sink)
    connector = sealed_connector(xdr_definition(), provider, product, make(sink))
    try:
        await spy.deliver(await connector.fetch_events(AT))
    except SealFailedError as error:
        return error.code is NotebookRefusal.SEAL_FAILED and not spy.seen, spy
    return False, spy


async def test_every_item_of_every_page_is_sealed_before_the_first_reaches_the_channel(
    provider: DevFileSecretsProvider,
) -> None:
    ordered, spy = await seals_before_delivery(provider, Sealer)
    assert ordered
    assert [item for item, _ in spy.seen] == ["e-1", "e-2", "e-3", "e-4", "e-5"]


async def test_a_failing_sink_delivers_nothing_and_fails_with_seal_failed(
    provider: DevFileSecretsProvider,
) -> None:
    closed, spy = await delivers_nothing_when_the_sink_fails(provider, Sealer)
    assert closed
    assert spy.seen == []


async def test_both_checks_catch_a_broker_that_returns_before_sealing(
    provider: DevFileSecretsProvider,
) -> None:
    ordered, spy = await seals_before_delivery(provider, ReturnsBeforeSealing)
    assert not ordered
    written_when_the_first_item_arrived = spy.seen[0][1]
    assert written_when_the_first_item_arrived == 0
    await asyncio.gather(*ReturnsBeforeSealing.pending)
    ReturnsBeforeSealing.pending.clear()
    closed, failed_spy = await delivers_nothing_when_the_sink_fails(provider, ReturnsBeforeSealing)
    assert not closed
    items_the_sink_never_wrote = failed_spy.seen
    assert items_the_sink_never_wrote
    for task in ReturnsBeforeSealing.pending:
        with pytest.raises(ConnectionError):
            await task
    ReturnsBeforeSealing.pending.clear()


@pytest.mark.parametrize("receipts", ["short", "reject_unmarked"])
async def test_receipts_that_do_not_confirm_every_item_fail_closed(
    provider: DevFileSecretsProvider, receipts: str
) -> None:
    """The failure is permanent, so the breaker is not touched."""
    sink = RecordingSink(receipts=receipts)
    deep: dict[str, JsonValue] = event(2, deep=nested(MAX_DEPTH + 1))
    product = Product(*pages([event(1), deep]))
    connector = sealed_connector(xdr_definition(), provider, product, Sealer(sink))
    with pytest.raises(SealFailedError) as caught:
        await connector.fetch_events(AT)
    assert str(caught.value) == "defender-xdr: alerts: seal_failed"
    assert isinstance(caught.value, PermanentConnectorError)


async def test_one_sink_call_per_read_with_the_context(provider: DevFileSecretsProvider) -> None:
    sink = RecordingSink()
    product = Product(*pages([event(1)], [event(2)]))
    connector = sealed_connector(
        xdr_definition(), provider, product, Sealer(sink, connector_version=3)
    )
    read = await connector.fetch_events_sealed(AT)
    ((context, candidates),) = sink.calls
    assert context == SealContext("defender-xdr", "alerts", BronzeStep.INTAKE, 3, False)
    assert [c.transport_id for c in candidates] == ["e-1", "e-2"]
    assert candidates[0].payload == {"title": PAYLOAD_VALUE}
    assert candidates[0].entity_ids == (f"device:{ENTITY_KEY}",)
    assert read.pages == 2
    assert [e.id for e in read.value] == ["e-1", "e-2"]
    assert read.sealed.newest() == AT


def nested(levels: int) -> JsonValue:
    value: JsonValue = "leaf"
    for _ in range(levels):
        value = {"n": value}
    return value


async def test_transport_rejects_are_sealed_and_never_delivered(
    provider: DevFileSecretsProvider,
) -> None:
    sink = RecordingSink()
    oversize = event(2, pad="x" * MAX_ITEM_BYTES)
    deeper_than_max_depth = event(3, deep=nested(MAX_DEPTH))
    without_a_mapping: dict[str, JsonValue] = {"title": PAYLOAD_VALUE}
    items: list[dict[str, JsonValue]] = [
        event(1),
        oversize,
        deeper_than_max_depth,
        without_a_mapping,
        event(5),
    ]
    product = Product(*pages(items))
    connector = sealed_connector(xdr_definition(), provider, product, Sealer(sink))
    read = await connector.fetch_events_sealed(AT)
    ((_context, candidates),) = sink.calls
    assert [c.reject for c in candidates] == [
        None,
        TransportReject.OVERSIZE,
        TransportReject.TOO_DEEP,
        TransportReject.TRANSPORT_SCHEMA,
        None,
    ]
    assert [e.id for e in read.value] == ["e-1", "e-5"]
    assert [e.delivered for e in read.sealed.entries] == [True, False, False, False, True]
    assert read.sealed.rejects() == {"oversize": 1, "too_deep": 1, "transport_schema": 1}
    assert len(read.sealed.ids()) == 5
    oversize_true_size_for_the_seal = candidates[1].size
    assert oversize_true_size_for_the_seal > MAX_ITEM_BYTES
    keyed_by_its_hash_in_the_sink = candidates[3].transport_id
    assert keyed_by_its_hash_in_the_sink is None
    assert {r.value for r in TransportReject} == TRANSPORT_REJECTS


def test_the_checks_are_the_intakes() -> None:
    """``{"a": "leaf"}`` is two levels deep, as the intake counts."""
    assert transport_reject({"a": nested(MAX_DEPTH - 2)}, MAX_ITEM_BYTES) is None
    deeper = {"a": nested(MAX_DEPTH - 1)}
    assert transport_reject(deeper, MAX_ITEM_BYTES) is TransportReject.TOO_DEEP
    payload: dict[str, JsonValue] = {"pad": "ä" * 100}
    assert payload_size(payload) == len('{"pad":""}') + 200
    assert transport_reject(payload, 209) is TransportReject.OVERSIZE
    assert transport_reject(payload, 210) is None
    candidate, value = event_candidate(EVENT_RECORD, event(7))
    assert value is not None
    assert candidate.reject is None
    assert candidate.occurred_at == AT


def test_the_item_limit_is_bounded() -> None:
    with pytest.raises(ValueError, match="max_item_bytes"):
        Sealer(RecordingSink(), max_item_bytes=MAX_ITEM_BYTES + 1)


def test_a_seal_names_a_broker_step() -> None:
    with pytest.raises(ValueError, match="intake, request or shadow"):
        SealContext("defender-xdr", "alerts", BronzeStep.FLOW)


async def test_inventory_is_sealed_whole(provider: DevFileSecretsProvider) -> None:
    machines = alerts_request(
        name="machines", path=tpl("/machines"), query={"top": tpl("{{ page.size }}")}
    )
    record: dict[str, JsonValue] = {
        "os": "Windows 11",
        "@knots.entity": {
            "entityId": f"device:{ENTITY_KEY}",
            "kind": "device",
            "displayName": "LAPTOP",
        },
    }
    sink = RecordingSink()
    product = Product(httpx.Response(200, json={"value": [record]}))
    connector = sealed_connector(xdr_definition(machines=machines), provider, product, Sealer(sink))
    (item,) = await connector.fetch_inventory()
    ((context, (candidate,)),) = sink.calls
    assert context.request_name == "machines"
    assert candidate.transport_id == f"device:{ENTITY_KEY}"
    assert candidate.event_kind == "device"
    assert candidate.payload == item.model_dump(mode="json", by_alias=True)


async def test_a_query_is_sealed_as_a_request_and_cut_after_the_seal(
    provider: DevFileSecretsProvider,
) -> None:
    items: list[dict[str, JsonValue]] = [{"id": f"a-{n}"} for n in range(205)]
    sink = RecordingSink()
    product = Product(httpx.Response(200, json={"value": list(items)}))
    connector = sealed_connector(endpoint_definition(), provider, product, Sealer(sink))
    read = await connector.query_sealed("alerts", {})
    ((context, candidates),) = sink.calls
    assert context.step is BronzeStep.REQUEST
    assert context.request_name == "query"
    assert len(candidates) == 205
    assert all(c.transport_id is None and c.event_kind == "alerts" for c in candidates)
    assert len(read.sealed.delivered()) == 200
    assert len(read.sealed.ids()) == 205
    result = await connector.query("alerts", {})
    assert len(result.items) == 200
    assert result.truncated is True


async def test_a_sealed_read_without_a_sink_fails_closed(provider: DevFileSecretsProvider) -> None:
    product = Product(*pages([event(1)]))
    connector = DeclarativeConnector(xdr_definition(), broker(xdr_definition(), provider, product))
    with pytest.raises(SealFailedError):
        await connector.fetch_events_sealed(AT)
    assert product.requests == []


def wire(request: httpx.Request) -> tuple[str, bytes, tuple[tuple[str, str], ...], bytes]:
    return (
        request.method,
        request.url.raw_path,
        tuple(sorted((k.lower(), v) for k, v in request.headers.items())),
        request.content,
    )


async def test_a_sealer_changes_no_byte_on_the_wire(provider: DevFileSecretsProvider) -> None:
    plain, sealed = Product(*pages([event(1)], [event(2)])), Product(*pages([event(1)], [event(2)]))
    definition = xdr_definition()
    without = await DeclarativeConnector(
        definition, broker(definition, provider, plain)
    ).fetch_events(AT)
    with_sink = await sealed_connector(
        definition, provider, sealed, Sealer(RecordingSink())
    ).fetch_events(AT)
    assert without == with_sink
    assert [wire(r) for r in plain.requests] == [wire(r) for r in sealed.requests]


def test_reprs_show_no_value() -> None:
    candidate, _ = event_candidate(EVENT_RECORD, event(1))
    shown = repr(candidate)
    assert PAYLOAD_VALUE not in shown
    assert ENTITY_KEY not in shown
    assert "e-1" not in shown
