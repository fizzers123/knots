"""The audit writer: turns outbox events into chained ``audit_log`` records.

It runs inside the caller's transaction, as the ``audit_append`` database role, which may
only insert into and read ``audit_log``, read ``outbox`` and set
``outbox.audit_processed_at``. A transaction-scoped advisory lock serialises writers, so
``seq`` stays gapless and every ``prevHash`` points at the real predecessor. Inserting the
record and marking the outbox row happen in the same transaction, so each event yields
exactly one record.

Run it in READ COMMITTED (the PostgreSQL default): the head of the chain is read after the
lock is taken and must see the previous writer's commit.

Payloads are scrubbed (:mod:`vibesoar_audit.scrub`) before they are chained, so free text,
CID and credentials that a module put into an event never reach the audit log.
"""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime

from pydantic import JsonValue
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from vibesoar_audit.chain import (
    ChainedRecord,
    ChainFields,
    ChainVerifier,
    MalformedRecord,
    Outcome,
    VerifyResult,
    format_timestamp,
    genesis_hash,
    json_object,
    normalize_ip,
)
from vibesoar_audit.filters import ExportFilter
from vibesoar_audit.scrub import scrub
from vibesoar_audit.settings import AuditSettings
from vibesoar_db.models import AuditRecord as AuditRow
from vibesoar_db.models import OutboxEvent

LOCK_KEY = 7_602_291_163_570_548
"""Key of the transaction-scoped advisory lock that serialises writers: arbitrary and
constant, it stands for "the audit chain"."""

AUDIT_META_KEY = "audit"
"""Optional payload key with audit-only metadata: ``{"outcome": ..., "sourceIp": ...}``."""

ACTION_MAX = 100
RESOURCE_MAX = 256
ACTOR_MAX = 64


@dataclass(frozen=True)
class Draft:
    """What a caller knows about an audit record before it is chained."""

    actor_id: str | None
    action: str
    resource: str
    outcome: Outcome
    source_ip: str | None
    details: dict[str, JsonValue]


def to_chained(row: AuditRow) -> ChainedRecord:
    fields = ChainFields(
        seq=row.seq,
        at=row.at,
        actor_id=row.actor_id,
        action=row.action,
        resource=row.resource,
        outcome=Outcome(row.outcome),
        source_ip=normalize_ip(row.source_ip),
        details=json_object(row.details),
        prev_hash=row.prev_hash,
    )
    return ChainedRecord(fields, row.hash)


def _chain_id(chain_id: str | None) -> str:
    return chain_id if chain_id is not None else AuditSettings().chain_id


def _cut(value: str, limit: int, name: str, truncated: list[JsonValue]) -> str:
    if len(value) > limit:
        truncated.append(name)
        return value[:limit]
    return value


def draft_from_event(event: OutboxEvent) -> Draft:
    """Map one outbox event to an audit record. Invalid audit metadata falls back safely.

    Values longer than their column are cut and named in ``details.truncated``; the full
    aggregate id stays in ``details.aggregateId``.
    """
    payload = json_object(event.payload)
    meta = payload.pop(AUDIT_META_KEY, None)
    outcome = Outcome.SUCCESS
    source_ip: str | None = None
    if isinstance(meta, dict):
        raw_outcome = meta.get("outcome")
        if isinstance(raw_outcome, str) and raw_outcome in {o.value for o in Outcome}:
            outcome = Outcome(raw_outcome)
        raw_ip = meta.get("sourceIp")
        if isinstance(raw_ip, str):
            try:
                source_ip = normalize_ip(raw_ip)
            except ValueError:
                source_ip = None
    kept, report = scrub(payload)
    truncated: list[JsonValue] = []
    actor = _cut(event.actor_id, ACTOR_MAX, "actorId", truncated) if event.actor_id else None
    action = _cut(event.event_type, ACTION_MAX, "action", truncated)
    resource = _cut(
        f"{event.aggregate_type}:{event.aggregate_id}", RESOURCE_MAX, "resource", truncated
    )
    details: dict[str, JsonValue] = {
        "eventId": str(event.event_id),
        "outboxId": event.id,
        "occurredAt": format_timestamp(event.occurred_at),
        "aggregateType": event.aggregate_type,
        "aggregateId": event.aggregate_id,
        "payload": kept,
        **report.as_details(),
    }
    if truncated:
        details["truncated"] = truncated
    return Draft(
        actor_id=actor,
        action=action,
        resource=resource,
        outcome=outcome,
        source_ip=source_ip,
        details=details,
    )


def _set_local_role(session: Session, role: str) -> None:
    session.execute(select(func.set_config("role", role, True)))


def head(session: Session, chain_id: str | None = None) -> tuple[int, str]:
    """``(seq, hash)`` of the newest record, or ``(0, genesis)`` for an empty log."""
    row = session.execute(
        select(AuditRow.seq, AuditRow.hash).order_by(AuditRow.seq.desc()).limit(1)
    ).first()
    if row is None:
        return 0, genesis_hash(_chain_id(chain_id))
    return row.seq, row.hash


def _chain(session: Session, drafts: Sequence[Draft], chain_id: str) -> list[ChainedRecord]:
    """Append ``drafts`` under the lock. The caller holds the lock and the role."""
    seq, prev_hash = head(session, chain_id)
    at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    records: list[ChainedRecord] = []
    for draft in drafts:
        seq += 1
        fields = ChainFields(
            seq=seq,
            at=at,
            actor_id=draft.actor_id,
            action=draft.action,
            resource=draft.resource,
            outcome=draft.outcome,
            source_ip=draft.source_ip,
            details=draft.details,
            prev_hash=prev_hash,
        )
        record = ChainedRecord(fields, fields.compute_hash())
        session.add(
            AuditRow(
                seq=fields.seq,
                at=fields.at,
                actor_id=fields.actor_id,
                action=fields.action,
                resource=fields.resource,
                outcome=fields.outcome.value,
                source_ip=fields.source_ip,
                details=dict(fields.details),
                prev_hash=fields.prev_hash,
                hash=record.hash,
            )
        )
        records.append(record)
        prev_hash = record.hash
    session.flush()
    return records


class _RoleScope:
    """``SET LOCAL ROLE`` for the block, restoring the previous role afterwards."""

    def __init__(self, session: Session, role: str | None) -> None:
        self._session = session
        self._role = role
        self._previous = "none"

    def _flush_with_the_callers_role(self) -> None:
        """Pending changes of the caller belong to the caller's role, not to ours."""
        self._session.flush()

    def __enter__(self) -> None:
        if self._role is None:
            return
        self._flush_with_the_callers_role()
        self._previous = self._session.execute(select(func.current_setting("role"))).scalar_one()
        _set_local_role(self._session, self._role)

    def __exit__(self, exc_type: type[BaseException] | None, *_: object) -> None:
        """Restore the previous role. After an error the transaction is aborted and rolls back
        the role anyway."""
        if self._role is not None and exc_type is None:
            _set_local_role(self._session, self._previous)


def append_pending(
    session: Session,
    *,
    role: str | None = "audit_append",
    limit: int = 500,
    chain_id: str | None = None,
) -> int:
    """Chain up to ``limit`` unprocessed outbox events. Returns how many were appended.

    Runs in the caller's transaction; the caller commits. ``role`` is set with
    ``SET LOCAL ROLE`` for the duration of the call (``None`` keeps the current role,
    for a login user that already has only the ``audit_append`` privileges). ``chain_id``
    defaults to ``VIBESOAR_AUDIT_CHAIN_ID``.
    """
    chain = _chain_id(chain_id)
    with _RoleScope(session, role):
        session.execute(select(func.pg_advisory_xact_lock(LOCK_KEY)))
        events = list(
            session.scalars(
                select(OutboxEvent)
                .where(OutboxEvent.audit_processed_at.is_(None))
                .order_by(OutboxEvent.id)
                .limit(limit)
            )
        )
        if not events:
            return 0
        _chain(session, [draft_from_event(event) for event in events], chain)
        session.execute(
            update(OutboxEvent)
            .where(OutboxEvent.id.in_([event.id for event in events]))
            .values(audit_processed_at=func.clock_timestamp())
            .execution_options(synchronize_session=False)
        )
        session.flush()
        return len(events)


def append_all(
    session: Session,
    *,
    role: str | None = "audit_append",
    batch: int = 500,
    chain_id: str | None = None,
) -> int:
    """Drain the outbox in batches within the caller's transaction."""
    total = 0
    while appended := append_pending(session, role=role, limit=batch, chain_id=chain_id):
        total += appended
    return total


def append_direct(
    session: Session,
    draft: Draft,
    *,
    role: str | None = "audit_append",
    chain_id: str | None = None,
) -> ChainedRecord:
    """Chain one record that has no outbox event, such as a ``vs-audit`` run.

    ``audit_append`` may not write the outbox, so tools audit themselves this way.
    """
    chain = _chain_id(chain_id)
    with _RoleScope(session, role):
        session.execute(select(func.pg_advisory_xact_lock(LOCK_KEY)))
        [record] = _chain(session, [draft], chain)
        return record


def iter_records(
    session: Session,
    *,
    from_seq: int | None = None,
    to_seq: int | None = None,
    batch: int = 1000,
    filter_: ExportFilter | None = None,
) -> Iterator[ChainedRecord]:
    """Stream records in ``seq`` order, optionally limited to an inclusive range and to
    the records an export filter keeps (AN-068)."""
    stmt = select(AuditRow).order_by(AuditRow.seq)
    if filter_ is not None:
        stmt = filter_.where(stmt)
    if from_seq is not None:
        stmt = stmt.where(AuditRow.seq >= from_seq)
    if to_seq is not None:
        stmt = stmt.where(AuditRow.seq <= to_seq)
    for row in session.scalars(stmt.execution_options(yield_per=batch)):
        yield to_chained(row)


def to_checked(row: AuditRow) -> ChainedRecord | MalformedRecord:
    """Like :func:`to_chained`, but a row that cannot be read becomes a broken link."""
    try:
        return to_chained(row)
    except ValueError as error:
        reason = str(error).splitlines()[0][:200] if str(error) else type(error).__name__
        return MalformedRecord(row.seq, row.hash, reason)


def iter_checked(
    session: Session, *, after_seq: int = 0, batch: int = 1000
) -> Iterator[ChainedRecord | MalformedRecord]:
    stmt = select(AuditRow).where(AuditRow.seq > after_seq).order_by(AuditRow.seq)
    for row in session.scalars(stmt.execution_options(yield_per=batch)):
        yield to_checked(row)


def verify_database(
    session: Session, chain_id: str | None = None, *, watch: Sequence[int] = ()
) -> VerifyResult:
    """Walk the whole ``audit_log`` and report the first broken link."""
    verifier = ChainVerifier(_chain_id(chain_id), watch=watch)
    verifier.feed(iter_checked(session))
    return verifier.result()
