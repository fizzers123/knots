"""Signed checkpoints: the defence against rewriting, truncating or emptying the chain.

The hash chain alone proves that the records agree with each other. Someone with owner
rights on the database can still delete the newest records, empty the table or rewrite
everything and recompute every hash. A checkpoint is the head of the chain at one moment,
``(chainId, seq, hash, at)``, signed with HMAC-SHA256 under a key that lives in the
secrets provider (never in the database) and stored outside the database: in an
append-only file and in the SIEM export. ``vs-audit verify --checkpoints`` fails when
the database no longer contains a checkpointed record with the checkpointed hash.

An anchor (``--anchor seq:hash``) is the same check without a signature, for a value the
operator took from a trusted place such as the SIEM.
"""

import hashlib
import hmac
import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, ValidationError

from vibesoar_audit.chain import VerifyResult, canonical_json, format_timestamp, genesis_hash
from vibesoar_connector_sdk.secrets import SecretsProvider

MIN_KEY_BYTES = 32
HASH_PATTERN = r"^[0-9a-f]{64}$"
KIND = "checkpoint"


class CheckpointError(ValueError):
    """A checkpoint file or anchor cannot be used. The message never contains the key."""


class CheckpointTamperedError(CheckpointError):
    """A checkpoint line is malformed, wrongly signed or from another chain: evidence."""


class _CheckpointLine(BaseModel):
    """Validation of one line read back from a checkpoint file (an untrusted boundary)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str = Field(pattern=f"^{KIND}$")
    chainId: str = Field(min_length=1, max_length=200)  # noqa: N815 - wire name
    seq: int = Field(ge=0)
    hash: str = Field(pattern=HASH_PATTERN)
    at: AwareDatetime
    mac: str = Field(pattern=HASH_PATTERN)


@dataclass(frozen=True)
class Checkpoint:
    chain_id: str
    seq: int
    hash: str
    at: datetime
    mac: str

    @staticmethod
    def signed_message(chain_id: str, seq: int, hash_: str, at: datetime) -> bytes:
        body: dict[str, JsonValue] = {
            "chainId": chain_id,
            "seq": seq,
            "hash": hash_,
            "at": format_timestamp(at),
        }
        return canonical_json(body).encode("utf-8")

    def to_json_line(self) -> str:
        return canonical_json(
            {
                "kind": KIND,
                "chainId": self.chain_id,
                "seq": self.seq,
                "hash": self.hash,
                "at": format_timestamp(self.at),
                "mac": self.mac,
            }
        )


def _mac(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def mac_of(key: bytes, message: bytes) -> str:
    """The checkpoint signature (HMAC-SHA256 under the checkpoint key) of any message.

    Export manifests (AN-068) are signed with it, so they need no key of their own.
    Their message is canonical JSON with a ``kind`` key, which a checkpoint's never has.
    """
    return _mac(key, message)


def mac_matches(key: bytes, message: bytes, mac: str) -> bool:
    return hmac.compare_digest(_mac(key, message), mac)


def sign(key: bytes, *, chain_id: str, seq: int, hash_: str, at: datetime) -> Checkpoint:
    mac = _mac(key, Checkpoint.signed_message(chain_id, seq, hash_, at))
    return Checkpoint(chain_id=chain_id, seq=seq, hash=hash_, at=at, mac=mac)


def signature_ok(key: bytes, checkpoint: Checkpoint) -> bool:
    expected = _mac(
        key,
        Checkpoint.signed_message(
            checkpoint.chain_id, checkpoint.seq, checkpoint.hash, checkpoint.at
        ),
    )
    return hmac.compare_digest(expected, checkpoint.mac)


async def load_key(provider: SecretsProvider, reference: str) -> bytes:
    """The HMAC key from the secrets provider. Too short a key is refused."""
    value = (await provider.get(reference)).get_secret_value().encode("utf-8")
    if len(value) < MIN_KEY_BYTES:
        msg = f"checkpoint key {reference!r} must be at least {MIN_KEY_BYTES} bytes"
        raise CheckpointError(msg)
    return value


def parse_line(line: str) -> Checkpoint:
    try:
        parsed = _CheckpointLine.model_validate_json(line)
    except ValidationError:
        msg = "not a valid checkpoint line"
        raise CheckpointError(msg) from None
    return Checkpoint(
        chain_id=parsed.chainId, seq=parsed.seq, hash=parsed.hash, at=parsed.at, mac=parsed.mac
    )


def load(path: Path, key: bytes, chain_id: str) -> list[Checkpoint]:
    """Read and authenticate every checkpoint. Any bad line makes the whole file untrusted."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        msg = f"cannot read checkpoints {path}: {error.strerror}"
        raise CheckpointError(msg) from None
    checkpoints: list[Checkpoint] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            checkpoint = parse_line(line)
        except CheckpointError as error:
            msg = f"checkpoint line {number}: {error}"
            raise CheckpointTamperedError(msg) from None
        if not signature_ok(key, checkpoint):
            msg = f"checkpoint line {number}: signature invalid"
            raise CheckpointTamperedError(msg)
        if checkpoint.chain_id != chain_id:
            msg = f"checkpoint line {number}: belongs to chain {checkpoint.chain_id!r}"
            raise CheckpointTamperedError(msg)
        checkpoints.append(checkpoint)
    return checkpoints


def append(path: Path, checkpoint: Checkpoint) -> None:
    """Append one line, durably, to a file only the owner can read and write."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (checkpoint.to_json_line() + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Anchor:
    seq: int
    hash: str
    source: str
    """Where the anchor came from, for messages: ``checkpoint line 3`` or ``--anchor``."""


_ANCHOR = re.compile(r"^(0|[1-9][0-9]{0,18}):([0-9a-f]{64})$")


def parse_anchor(value: str) -> Anchor:
    match = _ANCHOR.match(value.strip())
    if match is None:
        msg = "an anchor is <seq>:<64 hex digits of the record hash>"
        raise CheckpointError(msg)
    return Anchor(int(match[1]), match[2], "--anchor")


def anchors_from(checkpoints: Iterable[Checkpoint]) -> list[Anchor]:
    return [
        Anchor(c.seq, c.hash, f"checkpoint seq {c.seq} at {format_timestamp(c.at)}")
        for c in checkpoints
    ]


def check_anchors(result: VerifyResult, anchors: Sequence[Anchor], chain_id: str) -> list[str]:
    """Problems found by comparing the verified chain with trusted heads. Empty means fine.

    Requires ``result`` to have been produced with ``watch`` covering every anchor seq.
    Anchors beyond a broken link are not checked: the chain already failed there.
    """
    problems: list[str] = []
    observed = result.observed or {}
    for anchor in anchors:
        if anchor.seq == 0:
            if anchor.hash != genesis_hash(chain_id):
                problems.append(f"{anchor.source}: genesis differs (another chain id?)")
            continue
        if result.broken is not None and anchor.seq >= result.broken.seq:
            continue
        if anchor.seq > result.head_seq:
            problems.append(
                f"{anchor.source}: head seq {result.head_seq} is behind seq {anchor.seq}; "
                "records were removed"
            )
        elif observed.get(anchor.seq) != anchor.hash:
            problems.append(
                f"{anchor.source}: record seq {anchor.seq} differs from the trusted hash; "
                "the chain was rewritten"
            )
    return problems
