"""The hash chain without a database."""

import dataclasses
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import JsonValue

from vibesoar_audit.chain import (
    BreakReason,
    ChainedRecord,
    ChainFields,
    ChainVerifier,
    MalformedRecord,
    Outcome,
    canonical_json,
    format_timestamp,
    genesis_hash,
    normalize_ip,
    verify_chain,
)

CHAIN = "test-chain"
GENESIS = genesis_hash(CHAIN)
AT = datetime(2026, 10, 29, 8, 15, 0, 123456, tzinfo=UTC)


def build_chain(count: int) -> list[ChainedRecord]:
    records: list[ChainedRecord] = []
    prev = GENESIS
    for seq in range(1, count + 1):
        fields = ChainFields(
            seq=seq,
            at=AT + timedelta(seconds=seq),
            actor_id="rkeller",
            action="ticket.transitioned",
            resource=f"ticket:SEC-INC-{48212 + seq}",
            outcome=Outcome.SUCCESS,
            source_ip="198.51.100.7",
            details={"toState": "contained", "n": seq},
            prev_hash=prev,
        )
        record = ChainedRecord(fields, fields.compute_hash())
        records.append(record)
        prev = record.hash
    return records


def test_canonical_json_is_sorted_compact_utf8() -> None:
    assert (
        canonical_json({"b": 1, "a": [True, None, "Zürich"]}) == '{"a":[true,null,"Zürich"],"b":1}'
    )


def test_integral_floats_are_written_as_integers() -> None:
    assert canonical_json({"x": 1.0, "y": 1.5, "z": [2.0]}) == '{"x":1,"y":1.5,"z":[2]}'


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf")])
def test_non_finite_floats_are_rejected(value: float) -> None:
    with pytest.raises(ValueError, match="NaN"):
        canonical_json({"x": value})


def test_hash_is_sha256_over_canonical_body_including_prev_hash() -> None:
    record = build_chain(1)[0]
    body = record.fields.body()
    assert body["prevHash"] == GENESIS
    assert set(body) == {
        "seq",
        "at",
        "actorId",
        "action",
        "resource",
        "outcome",
        "sourceIp",
        "details",
        "prevHash",
    }
    expected = hashlib.sha256(canonical_json(body).encode()).hexdigest()
    assert record.hash == expected
    assert len(record.hash) == 64


type Change = Callable[[ChainFields], ChainFields]


@pytest.mark.parametrize(
    "change",
    [
        lambda f: dataclasses.replace(f, seq=2),
        lambda f: dataclasses.replace(f, at=AT + timedelta(microseconds=1)),
        lambda f: dataclasses.replace(f, actor_id="mmuster"),
        lambda f: dataclasses.replace(f, actor_id=None),
        lambda f: dataclasses.replace(f, action="ticket.created"),
        lambda f: dataclasses.replace(f, resource="ticket:SEC-INC-1"),
        lambda f: dataclasses.replace(f, outcome=Outcome.DENIED),
        lambda f: dataclasses.replace(f, source_ip="198.51.100.8"),
        lambda f: dataclasses.replace(f, details={"toState": "resolved", "n": 1}),
        lambda f: dataclasses.replace(f, prev_hash="f" * 64),
    ],
)
def test_every_field_is_covered_by_the_hash(change: Change) -> None:
    fields = build_chain(1)[0].fields
    changed = change(fields)
    assert changed.compute_hash() != fields.compute_hash()


def test_timestamps_are_utc_with_microseconds() -> None:
    zurich = timezone(timedelta(hours=1))
    assert format_timestamp(datetime(2026, 10, 29, 9, 0, tzinfo=zurich)) == (
        "2026-10-29T08:00:00.000000Z"
    )


def test_naive_timestamps_are_rejected() -> None:
    with pytest.raises(ValueError, match="timezone"):
        format_timestamp(datetime(2026, 10, 29))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.47", "203.0.113.47"),
        ("203.0.113.47/32", "203.0.113.47"),
        ("2001:DB8::1", "2001:db8::1"),
        (None, None),
    ],
)
def test_normalize_ip(raw: str | None, expected: str | None) -> None:
    assert normalize_ip(raw) == expected


@pytest.mark.parametrize("raw", ["203.0.113.0/24", "not-an-ip", ""])
def test_normalize_ip_rejects_networks_and_garbage(raw: str) -> None:
    with pytest.raises(ValueError, match=r".+"):
        normalize_ip(raw)


def test_empty_chain_is_valid() -> None:
    result = verify_chain([], CHAIN)
    assert result.ok
    assert (result.checked, result.head_seq, result.head_hash) == (0, 0, GENESIS)


def test_intact_chain_is_valid() -> None:
    chain = build_chain(5)
    result = verify_chain(chain, CHAIN)
    assert result.ok
    assert (result.checked, result.head_seq, result.head_hash) == (5, 5, chain[-1].hash)


def test_changed_content_is_a_hash_mismatch_at_that_record() -> None:
    chain = build_chain(5)
    tampered = dataclasses.replace(chain[2].fields, actor_id="mallory")
    chain[2] = ChainedRecord(tampered, chain[2].hash)
    result = verify_chain(chain, CHAIN)
    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (3, BreakReason.HASH_MISMATCH)
    assert (result.checked, result.head_seq) == (2, 2)


def test_rehashed_record_breaks_the_next_link() -> None:
    chain = build_chain(5)
    tampered = dataclasses.replace(chain[2].fields, actor_id="mallory")
    chain[2] = ChainedRecord(tampered, tampered.compute_hash())
    result = verify_chain(chain, CHAIN)
    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (4, BreakReason.PREV_HASH_MISMATCH)
    assert result.broken.expected == chain[2].hash
    assert result.broken.found == chain[3].fields.prev_hash


def test_missing_record_is_a_seq_gap() -> None:
    chain = build_chain(5)
    del chain[1]
    result = verify_chain(chain, CHAIN)
    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (3, BreakReason.SEQ_GAP)
    assert "expected 2" in result.broken.describe()


def test_missing_first_record_is_detected() -> None:
    result = verify_chain(build_chain(3)[1:], CHAIN)
    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (2, BreakReason.SEQ_GAP)


def test_swapped_records_are_detected() -> None:
    chain = build_chain(4)
    chain[1], chain[2] = chain[2], chain[1]
    result = verify_chain(chain, CHAIN)
    assert result.broken is not None
    assert result.broken.seq == 3


def test_json_line_contains_body_and_hash() -> None:
    record = build_chain(1)[0]
    line = record.to_json_line()
    details: JsonValue = record.fields.body()["details"]
    assert line.startswith('{"action":"ticket.transitioned"')
    assert f'"hash":"{record.hash}"' in line
    assert canonical_json(details) in line


def test_genesis_is_bound_to_the_chain_id() -> None:
    assert hashlib.sha256(b"vibesoar-audit:test-chain").hexdigest() == GENESIS
    assert GENESIS != "0" * 64
    assert genesis_hash("bank-prod") != GENESIS


def test_empty_chain_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="chain id"):
        genesis_hash("")


def test_chain_of_another_deployment_fails_at_seq_1() -> None:
    result = verify_chain(build_chain(2), "another-bank")
    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (1, BreakReason.PREV_HASH_MISMATCH)


def test_malformed_record_is_a_broken_link() -> None:
    chain: list[ChainedRecord | MalformedRecord] = list(build_chain(3))
    chain[1] = MalformedRecord(2, "a" * 64, "invalid outcome")
    result = verify_chain(chain, CHAIN)
    assert result.broken is not None
    assert (result.broken.seq, result.broken.reason) == (2, BreakReason.MALFORMED)
    assert "invalid outcome" in result.broken.describe()


def test_incremental_feeding_matches_one_pass() -> None:
    chain = build_chain(7)
    verifier = ChainVerifier(CHAIN, watch=[3, 7])
    assert verifier.feed(chain[:3])
    assert verifier.feed(chain[3:])
    result = verifier.result()
    assert result == verify_chain(chain, CHAIN, watch=[3, 7])
    assert result.observed == {3: chain[2].hash, 7: chain[6].hash}


def test_feeding_stops_after_a_break() -> None:
    chain = build_chain(4)
    verifier = ChainVerifier(CHAIN)
    assert not verifier.feed(chain[1:])
    assert not verifier.feed(chain[:1])
    assert verifier.result().checked == 0
