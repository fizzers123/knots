"""Records a flow emits are validated against the contract before they reach a store, and
nothing a flow reports can carry values out (field names must be the item's own keys)."""

import asyncio
import json
from pathlib import Path

from knots.protocol import Mode, RecordKind
from pydantic import JsonValue

from vibesoar_worker.flows.channel import Channel
from vibesoar_worker.flows.records import RunSink
from vibesoar_worker.signals.normalisers import Status

ITEM: dict[str, JsonValue] = {
    "id": "e1",
    "kind": "alert",
    "payload": {"severity": "x", "evidence": [{"ip": "1"}]},
}
SIGNAL = {
    "externalId": "x-1",
    "kind": "alert",
    "severity": "high",
    "title": "Alert‮ title",
    "observedAt": "2026-10-27T08:00:00Z",
}


def test_a_valid_signal_is_kept_with_a_plain_title() -> None:
    sink = RunSink.for_batch([ITEM])
    assert sink.accept(RecordKind.SIGNAL, dict(SIGNAL), "e1")
    [outcome] = sink.outcomes_for(["e1"])
    assert outcome.status is Status.EMITTED
    assert outcome.record is not None
    assert outcome.record["title"] == "Alert title"


def test_broken_records_are_rejected_and_counted() -> None:
    sink = RunSink.for_batch([ITEM, {"id": "e2"}, {"id": "e3"}])
    assert not sink.accept(RecordKind.SIGNAL, {**SIGNAL, "severity": "urgent"}, "e1")
    assert not sink.accept(RecordKind.SIGNAL, {**SIGNAL, "sourceId": "sentinel"}, "e2")
    assert not sink.accept(RecordKind.SIGNAL, dict(SIGNAL), "not-in-batch")
    assert sink.accept(RecordKind.SIGNAL, dict(SIGNAL), "e3")
    assert not sink.accept(RecordKind.SIGNAL, dict(SIGNAL), "e3")
    assert not sink.accept(
        RecordKind.ENTITY, {"id": "device:a", "kind": "user", "displayName": "a"}, None
    )
    assert not sink.accept(RecordKind.CONTEXT_SECTION, {"kind": "nope", "status": "ok"}, None)
    assert not sink.accept(RecordKind.ENTITY, {"id": "device:a", "x": "a" * 70_000}, None)
    assert (sink.accepted, sink.rejected) == (1, 7)
    assert sink.reasons == {
        "record_schema": 4,
        "unknown_item": 1,
        "repeated_item": 1,
        "oversize": 1,
    }
    assert [o.reason for o in sink.outcomes_for(["e1", "e2", "e4"])] == [
        "record_schema",
        "record_schema",
        "normaliser_error",
    ]


def test_skips_carry_codes_and_the_items_own_field_names_only() -> None:
    sink = RunSink.for_batch([ITEM, {"id": "e2"}, {"id": "e3"}])
    sink.skip("e1", "schema", ["payload.severity", "evidence.0.ip", "CH93 0000 IBAN", "(root)"])
    sink.skip("e2", "Not A Code!", [])
    sink.skip("e3", None, [])
    sink.skip("e3", None, [])
    first, second, third = sink.outcomes_for(["e1", "e2", "e3"])
    assert first.fields == ("payload.severity", "evidence.0.ip", "(root)")
    assert second.reason == "flow_rejected"
    assert third.status is Status.IGNORED
    assert sink.reasons == {"repeated_item": 1}


async def _talk(channel: Channel, *lines: bytes) -> list[bytes]:
    reader, writer = await asyncio.open_unix_connection(str(channel.path))
    answers: list[bytes] = []
    for line in lines:
        writer.write(line + b"\n")
        await writer.drain()
        try:
            answers.append(await asyncio.wait_for(reader.readline(), 2))
        except TimeoutError:
            answers.append(b"")
    writer.close()
    return answers


async def test_the_channel_answers_nothing_before_the_sandbox_is_ready(tmp_path: Path) -> None:
    async with Channel(tmp_path, Mode.RUN, batch=[{"id": "a"}]) as channel:
        answers = await _talk(channel, json.dumps({"op": "hello", "token": channel.token}).encode())
        await channel.wait_done(2)
    assert answers == [b'{"ok":false,"error":"protocol"}\n']
    assert channel.state.error == "sandbox_status_missing"


async def test_the_channel_needs_the_run_token(tmp_path: Path) -> None:
    async with Channel(tmp_path, Mode.RUN, batch=[{"id": "a"}]) as channel:
        answers = await _talk(
            channel,
            b'{"op":"sandbox","status":"ready","landlockAbi":7}',
            b'{"op":"hello","token":"guess"}',
        )
        await channel.wait_done(2)
    assert answers[-1] == b'{"ok":false,"error":"protocol"}\n'
    assert channel.state.error == "bad_hello"


async def test_a_test_channel_accepts_only_the_report(tmp_path: Path) -> None:
    async with Channel(tmp_path, Mode.TEST) as channel:
        await _talk(channel, b'{"op":"sandbox","status":"ready"}', b'{"op":"batch","offset":0}')
        await channel.wait_done(2)
    assert channel.state.error == "unexpected_operation"
    assert channel.state.report is None


async def test_large_batches_are_paged_under_the_line_limit(tmp_path: Path) -> None:
    batch: list[dict[str, JsonValue]] = [{"id": f"i{n}", "blob": "x" * 60_000} for n in range(120)]
    async with Channel(tmp_path, Mode.RUN, batch=batch) as channel:
        reader, writer = await asyncio.open_unix_connection(str(channel.path), limit=2**23)
        writer.write(b'{"op":"sandbox","status":"ready"}\n')
        writer.write(json.dumps({"op": "hello", "token": channel.token}).encode() + b"\n")
        await writer.drain()
        await reader.readline()
        offset: int | None = 0
        seen = 0
        while offset is not None:
            writer.write(json.dumps({"op": "batch", "offset": offset}).encode() + b"\n")
            await writer.drain()
            line = await reader.readline()
            assert len(line) < 4 * 1024 * 1024
            page = json.loads(line)
            seen += len(page["items"])
            offset = page["next"]
        writer.close()
    assert seen == 120


async def test_a_test_channel_takes_exactly_one_report(tmp_path: Path) -> None:
    """Review L2."""
    report = b'{"op":"report","report":{"passed":true}}'
    async with Channel(tmp_path, Mode.TEST) as channel:
        await _talk(channel, b'{"op":"sandbox","status":"ready"}', report, report)
        await channel.wait_closed(2)
    assert channel.state.error == "second_report"
    assert channel.state.report is None


async def test_only_emit_may_send_long_messages(tmp_path: Path) -> None:
    """Review M2: 64 KiB for every operation but emit."""
    async with Channel(tmp_path, Mode.RUN, batch=[{"id": "a"}]) as channel:
        long_lookup = json.dumps(
            {"op": "lookup", "what": "entity", "args": {"entityId": "x" * 70_000}}
        ).encode()
        await _talk(
            channel,
            b'{"op":"sandbox","status":"ready"}',
            json.dumps({"op": "hello", "token": channel.token}).encode(),
            long_lookup,
        )
        await channel.wait_closed(2)
    assert channel.state.error == "message_too_long"
