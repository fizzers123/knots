"""Signed checkpoints and anchors, without a database."""

import asyncio
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_audit import checkpoints
from vibesoar_audit.chain import ChainedRecord, ChainFields, Outcome, genesis_hash, verify_chain
from vibesoar_audit.checkpoints import (
    CheckpointError,
    CheckpointTamperedError,
    check_anchors,
    parse_anchor,
    sign,
    signature_ok,
)
from vibesoar_connector_sdk.secrets import DevFileSecretsProvider

CHAIN = "test-chain"
KEY = b"0123456789abcdef0123456789abcdef"
AT = datetime(2026, 10, 29, 8, 0, tzinfo=UTC)


def build_chain(count: int) -> list[ChainedRecord]:
    records: list[ChainedRecord] = []
    prev = genesis_hash(CHAIN)
    for seq in range(1, count + 1):
        fields = ChainFields(
            seq=seq,
            at=AT + timedelta(seconds=seq),
            actor_id="rkeller",
            action="ticket.updated",
            resource="ticket:SEC-INC-48213",
            outcome=Outcome.SUCCESS,
            source_ip=None,
            details={},
            prev_hash=prev,
        )
        record = ChainedRecord(fields, fields.compute_hash())
        records.append(record)
        prev = record.hash
    return records


def checkpoint_of(record: ChainedRecord) -> checkpoints.Checkpoint:
    return sign(KEY, chain_id=CHAIN, seq=record.fields.seq, hash_=record.hash, at=AT)


def test_signature_covers_chain_seq_hash_and_time() -> None:
    cp = sign(KEY, chain_id=CHAIN, seq=3, hash_="a" * 64, at=AT)
    assert signature_ok(KEY, cp)
    assert not signature_ok(b"x" * 32, cp)
    for changed in (
        sign(KEY, chain_id="other", seq=3, hash_="a" * 64, at=AT),
        sign(KEY, chain_id=CHAIN, seq=4, hash_="a" * 64, at=AT),
        sign(KEY, chain_id=CHAIN, seq=3, hash_="b" * 64, at=AT),
        sign(KEY, chain_id=CHAIN, seq=3, hash_="a" * 64, at=AT + timedelta(seconds=1)),
    ):
        forged = checkpoints.Checkpoint(
            changed.chain_id, changed.seq, changed.hash, changed.at, cp.mac
        )
        assert not signature_ok(KEY, forged)


def test_file_round_trip_and_permissions(tmp_path: Path) -> None:
    path = tmp_path / "audit" / "checkpoints.jsonl"
    first, second = (checkpoint_of(r) for r in build_chain(2))
    checkpoints.append(path, first)
    checkpoints.append(path, second)
    assert path.stat().st_mode & 0o777 == 0o600
    assert checkpoints.load(path, KEY, CHAIN) == [first, second]


def test_forged_signature_is_tamper_evidence(tmp_path: Path) -> None:
    path = tmp_path / "cp.jsonl"
    checkpoints.append(path, checkpoint_of(build_chain(1)[0]))
    line = json.loads(path.read_text())
    line["seq"] = 0
    path.write_text(json.dumps(line) + "\n")
    with pytest.raises(CheckpointTamperedError, match="line 1: signature invalid"):
        checkpoints.load(path, KEY, CHAIN)


def test_wrong_key_is_tamper_evidence(tmp_path: Path) -> None:
    path = tmp_path / "cp.jsonl"
    checkpoints.append(path, checkpoint_of(build_chain(1)[0]))
    with pytest.raises(CheckpointTamperedError, match="signature invalid"):
        checkpoints.load(path, b"y" * 32, CHAIN)


def test_checkpoint_of_another_chain_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "cp.jsonl"
    checkpoints.append(path, sign(KEY, chain_id="other", seq=1, hash_="a" * 64, at=AT))
    with pytest.raises(CheckpointTamperedError, match="belongs to chain 'other'"):
        checkpoints.load(path, KEY, CHAIN)


@pytest.mark.parametrize(
    "line",
    [
        "not json",
        "{}",
        '{"kind":"checkpoint","chainId":"c","seq":-1,"hash":"x","at":"y","mac":"z"}',
    ],
)
def test_malformed_lines_are_tamper_evidence(tmp_path: Path, line: str) -> None:
    path = tmp_path / "cp.jsonl"
    path.write_text(line + "\n")
    with pytest.raises(CheckpointTamperedError, match="line 1"):
        checkpoints.load(path, KEY, CHAIN)


def test_missing_file_is_an_error_not_evidence(tmp_path: Path) -> None:
    with pytest.raises(CheckpointError) as caught:
        checkpoints.load(tmp_path / "missing.jsonl", KEY, CHAIN)
    assert not isinstance(caught.value, CheckpointTamperedError)


def test_key_comes_from_the_secrets_provider(tmp_path: Path) -> None:
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({"audit/key": KEY.decode(), "audit/short": "short"}))
    provider = DevFileSecretsProvider(secrets_file)
    assert asyncio.run(checkpoints.load_key(provider, "audit/key")) == KEY
    with pytest.raises(CheckpointError, match="at least 32 bytes"):
        asyncio.run(checkpoints.load_key(provider, "audit/short"))


@pytest.mark.parametrize(
    "value", ["3", "3:abc", "x:" + "a" * 64, "-1:" + "a" * 64, "3:" + "A" * 64]
)
def test_invalid_anchors_are_rejected(value: str) -> None:
    with pytest.raises(CheckpointError, match="anchor"):
        parse_anchor(value)


def anchored_problems(chain: list[ChainedRecord], anchor_from: ChainedRecord) -> list[str]:
    anchors = checkpoints.anchors_from([checkpoint_of(anchor_from)])
    result = verify_chain(chain, CHAIN, watch=[a.seq for a in anchors])
    assert result.ok, "these attacks keep the chain itself consistent"
    return check_anchors(result, anchors, CHAIN)


def test_intact_chain_matches_its_checkpoint() -> None:
    chain = build_chain(5)
    assert anchored_problems(chain, chain[3]) == []


def test_truncated_tail_is_detected() -> None:
    chain = build_chain(5)
    [problem] = anchored_problems(chain[:3], chain[4])
    assert "head seq 3 is behind seq 5" in problem


def test_emptied_log_is_detected() -> None:
    [problem] = anchored_problems([], build_chain(2)[1])
    assert "head seq 0 is behind seq 2" in problem


def test_full_rewrite_with_recomputed_hashes_is_detected() -> None:
    original = build_chain(4)
    rewritten: list[ChainedRecord] = []
    prev = genesis_hash(CHAIN)
    for record in original:
        fields = dataclasses.replace(record.fields, actor_id="mallory", prev_hash=prev)
        rewritten.append(ChainedRecord(fields, fields.compute_hash()))
        prev = rewritten[-1].hash
    [problem] = anchored_problems(rewritten, original[2])
    assert "record seq 3 differs" in problem


def test_genesis_anchor_must_match_the_chain_id() -> None:
    result = verify_chain([], CHAIN)
    good = parse_anchor(f"0:{genesis_hash(CHAIN)}")
    bad = parse_anchor(f"0:{genesis_hash('other')}")
    assert check_anchors(result, [good], CHAIN) == []
    assert "genesis differs" in check_anchors(result, [bad], CHAIN)[0]


def test_anchor_beyond_a_broken_link_is_left_to_the_chain_check() -> None:
    chain = build_chain(4)
    del chain[1]
    anchors = [parse_anchor(f"4:{chain[-1].hash}")]
    result = verify_chain(chain, CHAIN, watch=[4])
    assert result.broken is not None
    assert check_anchors(result, anchors, CHAIN) == []
