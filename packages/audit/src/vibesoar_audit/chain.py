"""The hash chain: canonical JSON, record hashes and verification (NFR-06).

A record's hash is ``SHA-256(canonical_json(body))``, hex encoded, where ``body`` holds
every column except ``hash`` itself, including ``prevHash``. The first record uses
:func:`genesis_hash` of the deployment's chain id as its ``prevHash``, so a chain cannot be
replayed into another deployment. Changing any field of any record, removing a record or
reordering records breaks the chain at that point. Truncating the tail or rewriting the
whole chain is only visible against a signed checkpoint (:mod:`vibesoar_audit.checkpoints`).

Canonical JSON: keys sorted, no whitespace, UTF-8, floats with an integral value written
as integers (PostgreSQL ``jsonb`` may round-trip ``1.0`` as ``1``), NaN and infinities
rejected. Timestamps are UTC, RFC 3339 with six fractional digits and a ``Z``.
"""

import hashlib
import ipaddress
import json
import math
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import JsonValue, TypeAdapter

from vibesoar_contracts.audit import AuditBreakReason, AuditOutcome


def genesis_hash(chain_id: str) -> str:
    """``prevHash`` of the first record: ``SHA-256("vibesoar-audit:" + chain_id)``."""
    if not chain_id:
        msg = "the audit chain id must not be empty"
        raise ValueError(msg)
    return hashlib.sha256(f"vibesoar-audit:{chain_id}".encode()).hexdigest()


_JSON_OBJECT: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


Outcome = AuditOutcome
"""The wire enum from ``vibesoar_contracts.audit``, so chained and returned values agree."""


def format_timestamp(value: datetime) -> str:
    """RFC 3339 in UTC with microseconds, for example ``2026-10-29T08:15:00.000000Z``."""
    if value.tzinfo is None:
        msg = "audit timestamps must be timezone aware"
        raise ValueError(msg)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_ip(value: object) -> str | None:
    """A single address in its canonical text form. Networks and garbage are rejected."""
    if value is None:
        return None
    text = str(value)
    if "/" in text:
        interface = ipaddress.ip_interface(text)
        if interface.network.prefixlen != interface.max_prefixlen:
            msg = "source IP must be a single address"
            raise ValueError(msg)
        return str(interface.ip)
    return str(ipaddress.ip_address(text))


def json_object(value: object) -> dict[str, JsonValue]:
    """Validate a ``jsonb`` value read from the database as a JSON object."""
    return _JSON_OBJECT.validate_python(value)


def _canonical_value(value: JsonValue) -> JsonValue:
    if isinstance(value, bool) or value is None or isinstance(value, int | str):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            msg = "NaN and infinity are not valid JSON"
            raise ValueError(msg)
        return int(value) if value.is_integer() else value
    if isinstance(value, list):
        return [_canonical_value(item) for item in value]
    return {key: _canonical_value(item) for key, item in value.items()}


def canonical_json(value: JsonValue) -> str:
    return json.dumps(
        _canonical_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


@dataclass(frozen=True)
class ChainFields:
    """Every hashed column of one ``audit_log`` row."""

    seq: int
    at: datetime
    actor_id: str | None
    action: str
    resource: str
    outcome: Outcome
    source_ip: str | None
    details: dict[str, JsonValue]
    prev_hash: str

    def body(self) -> dict[str, JsonValue]:
        """The camelCase JSON object that is hashed."""
        return {
            "seq": self.seq,
            "at": format_timestamp(self.at),
            "actorId": self.actor_id,
            "action": self.action,
            "resource": self.resource,
            "outcome": self.outcome.value,
            "sourceIp": self.source_ip,
            "details": _canonical_value(self.details),
            "prevHash": self.prev_hash,
        }

    def compute_hash(self) -> str:
        return hashlib.sha256(canonical_json(self.body()).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainedRecord:
    fields: ChainFields
    hash: str

    def to_json_line(self) -> str:
        """The record as one canonical JSON line, hash included, for JSON-lines export."""
        return canonical_json({**self.fields.body(), "hash": self.hash})


BreakReason = AuditBreakReason


@dataclass(frozen=True)
class MalformedRecord:
    """A row that could not be turned into a :class:`ChainedRecord`."""

    seq: int
    hash: str
    error: str


@dataclass(frozen=True)
class BrokenLink:
    seq: int
    reason: BreakReason
    expected: str
    found: str

    def describe(self) -> str:
        return f"seq {self.seq}: {self.reason.value} (expected {self.expected}, found {self.found})"


@dataclass(frozen=True)
class VerifyResult:
    checked: int
    """Records checked before the first broken link, or all of them."""
    head_seq: int
    """Seq of the last intact record, 0 for an empty log."""
    head_hash: str
    broken: BrokenLink | None = None
    observed: dict[int, str] | None = None
    """Hashes of the intact records whose seq was asked for (checkpoints, anchors)."""

    @property
    def ok(self) -> bool:
        return self.broken is None


class ChainVerifier:
    """Walks the chain from seq 1 in chunks and stops at the first broken link.

    Feeding is incremental, so a caller can fetch rows asynchronously and hash each chunk
    in a worker thread.
    """

    def __init__(self, chain_id: str, *, watch: Iterable[int] = ()) -> None:
        self._genesis = genesis_hash(chain_id)
        self._expected_seq = 1
        self._expected_prev = self._genesis
        self._checked = 0
        self._watch = set(watch)
        self._observed: dict[int, str] = {}
        self.broken: BrokenLink | None = None

    def _check(self, record: ChainedRecord) -> BrokenLink | None:
        fields = record.fields
        if fields.seq != self._expected_seq:
            return BrokenLink(
                fields.seq, BreakReason.SEQ_GAP, str(self._expected_seq), str(fields.seq)
            )
        if fields.prev_hash != self._expected_prev:
            return BrokenLink(
                fields.seq, BreakReason.PREV_HASH_MISMATCH, self._expected_prev, fields.prev_hash
            )
        actual = fields.compute_hash()
        if actual != record.hash:
            return BrokenLink(fields.seq, BreakReason.HASH_MISMATCH, actual, record.hash)
        return None

    def feed(self, records: Iterable[ChainedRecord | MalformedRecord]) -> bool:
        """Check the next records. Returns ``False`` once the chain is broken."""
        if self.broken is not None:
            return False
        for record in records:
            if isinstance(record, MalformedRecord):
                self.broken = BrokenLink(
                    record.seq, BreakReason.MALFORMED, "a valid record", record.error
                )
                return False
            broken = self._check(record)
            if broken is not None:
                self.broken = broken
                return False
            if record.fields.seq in self._watch:
                self._observed[record.fields.seq] = record.hash
            self._checked += 1
            self._expected_seq += 1
            self._expected_prev = record.hash
        return True

    def result(self) -> VerifyResult:
        return VerifyResult(
            checked=self._checked,
            head_seq=self._expected_seq - 1,
            head_hash=self._expected_prev,
            broken=self.broken,
            observed=dict(self._observed),
        )


def verify_chain(
    records: Iterable[ChainedRecord | MalformedRecord],
    chain_id: str,
    *,
    watch: Iterable[int] = (),
) -> VerifyResult:
    """Walk the whole chain from seq 1 and stop at the first broken link."""
    verifier = ChainVerifier(chain_id, watch=watch)
    verifier.feed(records)
    return verifier.result()
