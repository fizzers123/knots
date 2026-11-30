"""Signed export manifests and the check of an export file (AN-068).

A filtered export has gaps in its ``seq`` order, so it cannot be checked the way
``vs-audit verify`` walks the chain. It is checked record by record instead, and never
less strictly:

- **each record** is hashed again from its body (which holds its stored ``prevHash``);
  where two exported records are adjacent in the chain, the later one must point at the
  earlier one, and a record of seq 1 at the chain's genesis;
- **the manifest**, the file's last line, names the chain, the filter, the scanned range
  ``fromSeq..throughSeq`` with the hash of the record at ``throughSeq``, the count and a
  SHA-256 digest of every exported ``seq:hash``. It is signed with the checkpoint key and
  algorithm (:func:`vibesoar_audit.checkpoints.mac_of`), so a record added, dropped,
  replaced or moved breaks the digest, and every record must match the named filter and
  range. A checkpoint of ``throughSeq`` comes before it, like at the end of every export;
- **against the database** (``vs-audit verify-export --database``): the full chain
  verification, every exported record equal to the database's record of its seq, and the
  filter run again over the range, which must return exactly the exported records
  (nothing was left out).

An unfiltered export is a contiguous run of the chain ending in a signed checkpoint of
its last record; it needs no manifest. A file with neither (an API page, or
``--no-checkpoint``) is unauthenticated offline and is proven only with ``--database``.
"""

import hashlib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from itertools import pairwise
from pathlib import Path

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue
from sqlalchemy import select
from sqlalchemy.orm import Session

from vibesoar_audit.chain import (
    ChainedRecord,
    ChainFields,
    Outcome,
    canonical_json,
    format_timestamp,
    genesis_hash,
)
from vibesoar_audit.checkpoints import (
    HASH_PATTERN,
    Checkpoint,
    CheckpointError,
    mac_matches,
    mac_of,
    parse_line,
    signature_ok,
)
from vibesoar_audit.filters import ExportFilter, FilterError
from vibesoar_db.models import AuditRecord as AuditRow

KIND = "export_manifest"
SYSLOG_BOM = "﻿"
DB_CHUNK = 1000


class ExportFileError(ValueError):
    """The export file cannot be read at all (exit 2). The message never holds the key."""


class Digest:
    """SHA-256 over ``"<seq>:<hash>\\n"`` of every exported record, in file order."""

    def __init__(self) -> None:
        self._sha = hashlib.sha256()
        self.count = 0

    def add(self, seq: int, hash_: str) -> None:
        self._sha.update(f"{seq}:{hash_}\n".encode("ascii"))
        self.count += 1

    def tap(self, records: Iterable[ChainedRecord]) -> Iterator[ChainedRecord]:
        for record in records:
            self.add(record.fields.seq, record.hash)
            yield record

    def hexdigest(self) -> str:
        return self._sha.hexdigest()


@dataclass(frozen=True)
class Manifest:
    chain_id: str
    filter: ExportFilter
    from_seq: int
    through_seq: int
    through_hash: str
    count: int
    digest: str
    at: datetime
    mac: str

    def body(self) -> dict[str, JsonValue]:
        """Every signed field. ``kind`` keeps it apart from a checkpoint's message."""
        return {
            "kind": KIND,
            "chainId": self.chain_id,
            "filter": self.filter.to_json(),
            "fromSeq": self.from_seq,
            "throughSeq": self.through_seq,
            "throughHash": self.through_hash,
            "count": self.count,
            "digest": self.digest,
            "at": format_timestamp(self.at),
        }

    def signed_message(self) -> bytes:
        return canonical_json(self.body()).encode("utf-8")

    def to_json_line(self) -> str:
        return canonical_json({**self.body(), "mac": self.mac})


def sign_manifest(
    key: bytes,
    *,
    chain_id: str,
    filter_: ExportFilter,
    from_seq: int,
    through_seq: int,
    through_hash: str,
    digest: Digest,
    at: datetime,
) -> Manifest:
    unsigned = Manifest(
        chain_id=chain_id,
        filter=filter_,
        from_seq=from_seq,
        through_seq=through_seq,
        through_hash=through_hash,
        count=digest.count,
        digest=digest.hexdigest(),
        at=at,
        mac="",
    )
    return replace(unsigned, mac=mac_of(key, unsigned.signed_message()))


def manifest_signature_ok(key: bytes, manifest: Manifest) -> bool:
    return mac_matches(key, manifest.signed_message(), manifest.mac)


def range_end(session: Session, to_seq: int | None, chain_id: str) -> tuple[int, str]:
    """``(seq, hash)`` of the last record at or before ``to_seq`` (the head without it)."""
    stmt = select(AuditRow.seq, AuditRow.hash).order_by(AuditRow.seq.desc()).limit(1)
    if to_seq is not None:
        stmt = stmt.where(AuditRow.seq <= to_seq)
    row = session.execute(stmt).first()
    return (0, genesis_hash(chain_id)) if row is None else (row.seq, row.hash)


class _RecordLine(BaseModel):
    """A record line of a file read back: an untrusted boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int = Field(ge=1)
    at: AwareDatetime
    actorId: str | None  # noqa: N815 - wire name
    action: str = Field(min_length=1)
    resource: str
    outcome: Outcome
    sourceIp: str | None  # noqa: N815 - wire name
    details: dict[str, JsonValue]
    prevHash: str = Field(pattern=HASH_PATTERN)  # noqa: N815 - wire name
    hash: str = Field(pattern=HASH_PATTERN)


class _ManifestLine(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str = Field(pattern=f"^{KIND}$")
    chainId: str = Field(min_length=1, max_length=200)  # noqa: N815 - wire name
    filter: dict[str, JsonValue]
    fromSeq: int = Field(ge=1)  # noqa: N815 - wire name
    throughSeq: int = Field(ge=0)  # noqa: N815 - wire name
    throughHash: str = Field(pattern=HASH_PATTERN)  # noqa: N815 - wire name
    count: int = Field(ge=0)
    digest: str = Field(pattern=HASH_PATTERN)
    at: AwareDatetime
    mac: str = Field(pattern=HASH_PATTERN)


def _json_of(line: str) -> str:
    """The JSON of a JSON line, or of a syslog message (after its BOM)."""
    if line.startswith("<") and SYSLOG_BOM in line:
        return line.split(SYSLOG_BOM, 1)[1]
    return line


def _parse_manifest(text: str) -> Manifest:
    parsed = _ManifestLine.model_validate_json(text)
    try:
        filter_ = ExportFilter.from_json(parsed.filter)
    except FilterError:
        msg = "not a valid export filter"
        raise ValueError(msg) from None
    return Manifest(
        chain_id=parsed.chainId,
        filter=filter_,
        from_seq=parsed.fromSeq,
        through_seq=parsed.throughSeq,
        through_hash=parsed.throughHash,
        count=parsed.count,
        digest=parsed.digest,
        at=parsed.at,
        mac=parsed.mac,
    )


def _parse_record(text: str) -> ChainedRecord:
    parsed = _RecordLine.model_validate_json(text)
    fields = ChainFields(
        seq=parsed.seq,
        at=parsed.at,
        actor_id=parsed.actorId,
        action=parsed.action,
        resource=parsed.resource,
        outcome=parsed.outcome,
        source_ip=parsed.sourceIp,
        details=parsed.details,
        prev_hash=parsed.prevHash,
    )
    return ChainedRecord(fields, parsed.hash)


@dataclass
class ExportCheck:
    """The offline check of one file. ``problems`` empty and ``authenticated`` means proven."""

    records: list[ChainFields] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    checkpoints: list[Checkpoint] = field(default_factory=list)
    manifest: Manifest | None = None
    problems: list[str] = field(default_factory=list)
    authenticated: bool = False
    """A signed manifest or checkpoint covers every record of the file."""

    @property
    def seqs(self) -> list[int]:
        return [record.seq for record in self.records]


class _Reader:
    def __init__(self, check: ExportCheck, key: bytes, chain_id: str) -> None:
        self.check = check
        self.key = key
        self.chain_id = chain_id
        self.trailer = False

    def line(self, number: int, raw: str) -> None:
        text = _json_of(raw)
        try:
            record = _parse_record(text)
        except ValueError:
            pass
        else:
            self.record(number, record)
            return
        try:
            checkpoint = parse_line(text)
        except CheckpointError:
            pass
        else:
            self.checkpoint(number, checkpoint)
            return
        try:
            manifest = _parse_manifest(text)
        except ValueError:
            self.check.problems.append(
                f"line {number}: not a record, a checkpoint or a manifest (malformed)"
            )
            return
        self.manifest(number, manifest)

    def record(self, number: int, record: ChainedRecord) -> None:
        check = self.check
        fields = record.fields
        if self.trailer:
            check.problems.append(f"line {number}: a record after the checkpoint or manifest")
        if fields.compute_hash() != record.hash:
            check.problems.append(f"seq {fields.seq}: hash_mismatch")
        if check.records:
            previous = check.records[-1]
            if fields.seq <= previous.seq:
                check.problems.append(f"seq {fields.seq}: out of order after seq {previous.seq}")
            elif fields.seq == previous.seq + 1 and fields.prev_hash != check.hashes[-1]:
                check.problems.append(f"seq {fields.seq}: prev_hash_mismatch")
        if fields.seq == 1 and fields.prev_hash != genesis_hash(self.chain_id):
            check.problems.append("seq 1: genesis differs (another chain id?)")
        check.records.append(fields)
        check.hashes.append(record.hash)

    def checkpoint(self, number: int, checkpoint: Checkpoint) -> None:
        self.trailer = True
        if self.check.manifest is not None:
            self.check.problems.append(f"line {number}: a checkpoint after the manifest")
        if not signature_ok(self.key, checkpoint):
            self.check.problems.append(f"line {number}: checkpoint signature invalid")
        elif checkpoint.chain_id != self.chain_id:
            self.check.problems.append(
                f"line {number}: checkpoint of chain {checkpoint.chain_id!r}"
            )
        else:
            self.check.checkpoints.append(checkpoint)

    def manifest(self, number: int, manifest: Manifest) -> None:
        self.trailer = True
        if self.check.manifest is not None:
            self.check.problems.append(f"line {number}: a second manifest")
            return
        if not manifest_signature_ok(self.key, manifest):
            self.check.problems.append(f"line {number}: manifest signature invalid")
        elif manifest.chain_id != self.chain_id:
            self.check.problems.append(f"line {number}: manifest of chain {manifest.chain_id!r}")
        self.check.manifest = manifest


def _check_manifest(check: ExportCheck, manifest: Manifest) -> None:
    digest = Digest()
    for record, hash_ in zip(check.records, check.hashes, strict=True):
        digest.add(record.seq, hash_)
        if not manifest.from_seq <= record.seq <= manifest.through_seq:
            check.problems.append(
                f"seq {record.seq}: outside the manifest's range "
                f"{manifest.from_seq}..{manifest.through_seq}"
            )
        if not manifest.filter.matches(record):
            check.problems.append(f"seq {record.seq}: does not match the manifest's filter")
        if record.seq == manifest.through_seq and hash_ != manifest.through_hash:
            check.problems.append(f"seq {record.seq}: differs from the manifest's throughHash")
    if digest.count != manifest.count:
        check.problems.append(
            f"manifest: {manifest.count} records signed, {digest.count} in the file"
        )
    if digest.hexdigest() != manifest.digest:
        check.problems.append("manifest: the records differ from the signed digest")
    for checkpoint in check.checkpoints:
        if (checkpoint.seq, checkpoint.hash) != (manifest.through_seq, manifest.through_hash):
            check.problems.append(
                f"checkpoint seq {checkpoint.seq}: not the manifest's end of range"
            )


def _check_run(check: ExportCheck) -> None:
    """Without a manifest: a contiguous run that ends in a signed checkpoint of its tail."""
    if not check.checkpoints:
        return
    if not check.records:
        check.problems.append("checkpoint without records and without a manifest")
        return
    seqs = check.seqs
    if any(b != a + 1 for a, b in pairwise(seqs)):
        check.problems.append("the records are not contiguous and no signed manifest names why")
    tail = (seqs[-1], check.hashes[-1])
    if not any((c.seq, c.hash) == tail for c in check.checkpoints):
        check.problems.append(f"no signed checkpoint covers the last record, seq {seqs[-1]}")


def check_file(path: Path, key: bytes, chain_id: str) -> ExportCheck:
    """Check an export file without the database."""
    check = ExportCheck()
    reader = _Reader(check, key, chain_id)
    try:
        with path.open(encoding="utf-8") as handle:
            for number, raw in enumerate(handle, start=1):
                line = raw.rstrip("\n")
                if line.strip():
                    reader.line(number, line)
    except OSError as error:
        msg = f"cannot read export {path}: {error.strerror or type(error).__name__}"
        raise ExportFileError(msg) from None
    except UnicodeDecodeError:
        msg = f"export {path} is not UTF-8"
        raise ExportFileError(msg) from None
    if check.manifest is not None:
        _check_manifest(check, check.manifest)
        check.authenticated = True
    else:
        _check_run(check)
        check.authenticated = bool(check.checkpoints) and bool(check.records)
    return check


def database_problems(session: Session, check: ExportCheck, *, head_seq: int) -> list[str]:
    """Compare the file with an intact chain whose last intact record is ``head_seq``."""
    problems: list[str] = []
    stored: dict[int, str] = {}
    pairs = list(zip(check.seqs, check.hashes, strict=True))
    wanted = [seq for seq, _ in pairs]
    if check.manifest is not None and check.manifest.through_seq > 0:
        wanted.append(check.manifest.through_seq)
    for start in range(0, len(wanted), DB_CHUNK):
        chunk = wanted[start : start + DB_CHUNK]
        rows = session.execute(
            select(AuditRow.seq, AuditRow.hash).where(AuditRow.seq.in_(chunk))
        ).all()
        stored.update({row.seq: row.hash for row in rows})
    for seq, hash_ in pairs:
        if seq > head_seq or seq not in stored:
            problems.append(f"seq {seq}: not in the intact chain")
        elif stored[seq] != hash_:
            problems.append(f"seq {seq}: differs from the database")
    manifest = check.manifest
    if manifest is None:
        return problems
    if manifest.through_seq > head_seq:
        problems.append(f"manifest: throughSeq {manifest.through_seq} is beyond the chain")
    elif manifest.through_seq > 0 and stored.get(manifest.through_seq) != manifest.through_hash:
        problems.append("manifest: throughHash differs from the database")
    problems.extend(_completeness(session, manifest, check.seqs))
    return problems


def _completeness(session: Session, manifest: Manifest, exported: Sequence[int]) -> list[str]:
    """The filter run again over the signed range must return exactly the file's records."""
    stmt = (
        select(AuditRow.seq)
        .where(AuditRow.seq >= manifest.from_seq, AuditRow.seq <= manifest.through_seq)
        .order_by(AuditRow.seq)
    )
    if not manifest.filter.empty:
        stmt = stmt.where(manifest.filter.clause())
    expected = set(session.scalars(stmt.execution_options(yield_per=DB_CHUNK)))
    got = set(exported)
    problems = [
        f"seq {seq}: matches the filter but is not in the file" for seq in sorted(expected - got)
    ]
    problems.extend(
        f"seq {seq}: in the file but does not match the filter in the database"
        for seq in sorted(got - expected)
    )
    return problems
