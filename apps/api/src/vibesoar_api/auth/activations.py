"""Role activations of a session (LV-040 R1, R2, R6): store, events and the effective roles.

Every request computes its principal's roles from the session's **eligible** roles (the
latest validated ID token) and its **open activations** here, through
``vibesoar_policy.roles.effective_roles``: unexpired, still eligible, conflict free.
Expiry is enforced on every request by time, whatever the rows say; closing an expired
row (``role.expired``) is bookkeeping that happens at the session's next request or at
the next sweep, never a precondition of the check.

Each change writes one outbox event in the same transaction as the row, so it yields
exactly one audit record (and, when the activation names a work item, one system note on
it): ``role.activated``, ``role.deactivated`` (``reason``: ``deactivated``,
``session_ended`` or ``ineligible``) and ``role.expired``. Payloads hold ids, roles and
times, never the justification (free text) or anything from the session cookie.

Changes of one person are serialised: a transaction-scoped advisory lock per user in
PostgreSQL (``DbRoleActivationStore``), an ``asyncio.Lock`` in memory. The conflict check
runs under that lock against the rows in the database, so two parallel requests cannot
both pass it; the partial unique index on open (session, role) is the second line.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol
from uuid import UUID

import structlog
from pydantic import JsonValue
from sqlalchemy import or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth.sessions import AuthSession
from vibesoar_api.kernel.db import get_engine
from vibesoar_contracts.enums import Role
from vibesoar_contracts.roles import (
    RoleActivation,
    RoleActivationEndReason,
    RoleActivationReason,
)
from vibesoar_db.models import OutboxEvent
from vibesoar_db.models import RoleActivation as ActivationRow
from vibesoar_db.rls import system_writes
from vibesoar_policy.roles import Activation, ActivationCheck, conflicts_with, effective_roles

log = structlog.get_logger("vibesoar.auth")

SYSTEM_ACTOR = "vibesoar"
"""KNOTS itself, for expiries and IdP-driven ends (the directory's system actor)."""
ACTIVATED = "role.activated"
DEACTIVATED = "role.deactivated"
EXPIRED = "role.expired"
READ = "role_activations.read"
LOCK_PREFIX = "knots.role_activation:"


@dataclass(frozen=True)
class OpenActivation:
    id: UUID
    role: Role
    reason: RoleActivationReason
    started_at: datetime
    expires_at: datetime
    ticket_id: str | None = None

    def as_policy(self) -> Activation:
        return Activation(self.role, self.started_at, self.expires_at)


@dataclass(frozen=True)
class ActivationRequest:
    role: Role
    expires_at: datetime
    justification: str
    ticket_id: str | None = None


type Decide = Callable[[frozenset[Role], frozenset[Role]], ActivationCheck]
"""``(effective roles of this session, roles held in other live sessions) -> check``."""
REFUSED = "role.activation_refused"


def refusal_payload(
    session: AuthSession, role: Role, reason: str, now: datetime
) -> dict[str, JsonValue]:
    return {
        "role": role.value,
        "sessionId": session.session_id,
        "reason": reason,
        "at": now.isoformat(),
        "audit": {"outcome": "denied"},
    }


@dataclass(frozen=True)
class HistoryQuery:
    user_id: str | None
    """``None``: everyone (auditors only, checked by the caller)."""
    active_only: bool
    before: tuple[datetime, UUID] | None
    limit: int
    reader_id: str | None = None
    """Set when someone reads other people's activations: one read audit record."""


def session_uuid(session: AuthSession) -> UUID:
    return UUID(session.session_id)


def roles_of(
    session: AuthSession, activations: Iterable[OpenActivation], now: datetime
) -> frozenset[Role]:
    """The roles of a request: active ∩ eligible, conflict free (R6)."""
    return effective_roles(session.eligible_roles, [a.as_policy() for a in activations], now)


def remaining_roles(remaining: Iterable[OpenActivation], now: datetime) -> frozenset[Role]:
    """For a closure without the session at hand (the sweep, another browser's request):
    the session's other open, unexpired activations (RR-5). Its eligibility and
    ``employee`` are not known there."""
    return frozenset(a.role for a in remaining if a.expires_at > now)


def _role_label(role: Role) -> str:
    return role.value.replace("_", " ")


def event_payload(
    *,
    session_id: str,
    activation: OpenActivation,
    reason: RoleActivationReason | RoleActivationEndReason,
    active_after: Iterable[Role],
    at: datetime,
) -> dict[str, JsonValue]:
    """The outbox payload of a role event. Ids, roles and times only.

    An activation for a work item also carries the ticket id, verb and object of the
    system note the activity consumer writes on that ticket."""
    active: list[JsonValue] = [r.value for r in sorted(active_after)]
    payload: dict[str, JsonValue] = {
        "role": activation.role.value,
        "activationId": str(activation.id),
        "sessionId": session_id,
        "reason": reason.value,
        "startedAt": activation.started_at.isoformat(),
        "expiresAt": activation.expires_at.isoformat(),
        "at": at.isoformat(),
        "activeRoles": active,
    }
    if activation.ticket_id is not None:
        payload["ticketId"] = activation.ticket_id
        if isinstance(reason, RoleActivationReason):
            payload["verb"] = "activated the role"
            payload["object"] = (
                f"{_role_label(activation.role)} until {activation.expires_at:%Y-%m-%d %H:%M} UTC"
            )
        else:
            payload["verb"] = "no longer works as"
            payload["object"] = f"{_role_label(activation.role)} ({reason.value.replace('_', ' ')})"
    return payload


@dataclass(frozen=True)
class RecordedEvent:
    """An event as the in-memory store records it (tests)."""

    event_type: str
    user_id: str
    actor_id: str
    payload: dict[str, JsonValue]


class RoleActivationStore(Protocol):
    def using(self, db: AsyncSession) -> "RoleActivationStore":
        """The same store on a request's database session (committed per call), so a
        route's changes go where its ``get_session`` goes. The middleware and the sign-in
        use the store's own transactions."""
        ...

    async def open_default(
        self,
        session: AuthSession,
        role: Role,
        expires_at: datetime,
        now: datetime,
        live: frozenset[str],
    ) -> OpenActivation | None:
        """The default role of a new session (``reason = default``). ``None`` when the
        person holds a conflicting role in another live session: then the new session
        starts without it (deny by default)."""
        ...

    async def current(self, session: AuthSession, now: datetime) -> tuple[OpenActivation, ...]:
        """The open, unexpired, eligible activations of ``session``. Closes its expired
        rows (``role.expired``) and those whose role is no longer eligible
        (``role.deactivated``, ``ineligible``) on the way."""
        ...

    async def activate(
        self,
        session: AuthSession,
        request: ActivationRequest,
        now: datetime,
        decide: Decide,
        live: frozenset[str],
    ) -> OpenActivation | ActivationCheck:
        """Under the person's lock: ``decide`` sees the effective roles of this session
        and the roles held in the person's other ``live`` sessions, then the row and its
        event are written. Returns the refusal when ``decide`` refuses. Open rows of the
        person's sessions that are no longer live are closed (``session_ended``)."""
        ...

    async def record_refusal(
        self, session: AuthSession, role: Role, reason: str, now: datetime
    ) -> None:
        """One ``denied`` audit record for a refused activation (no activity entry)."""
        ...

    async def deactivate(
        self, session: AuthSession, role: Role, now: datetime
    ) -> OpenActivation | None:
        """End the open activation of ``role`` early; ``None`` when none is open."""
        ...

    async def end_session(self, session: AuthSession, now: datetime, actor_id: str) -> int:
        """Close every open activation of an ended session (``session_ended``)."""
        ...

    async def sweep(self, now: datetime) -> int:
        """Close every due activation of any session (``role.expired``)."""
        ...

    async def history(self, query: HistoryQuery, now: datetime) -> list[RoleActivation]: ...


@dataclass
class _Row:
    id: UUID
    user_id: str
    session_id: str
    role: Role
    reason: RoleActivationReason
    started_at: datetime
    expires_at: datetime
    justification: str | None
    ticket_id: str | None
    ended_at: datetime | None = None
    end_reason: RoleActivationEndReason | None = None

    def open(self) -> OpenActivation:
        return OpenActivation(
            self.id, self.role, self.reason, self.started_at, self.expires_at, self.ticket_id
        )

    def contract(self) -> RoleActivation:
        return RoleActivation(
            id=str(self.id),
            user_id=self.user_id,
            role=self.role,
            reason=self.reason,
            session_id=self.session_id,
            started_at=self.started_at,
            expires_at=self.expires_at,
            ended_at=self.ended_at,
            end_reason=self.end_reason,
            justification=self.justification,
            ticket_id=self.ticket_id,
        )


@dataclass
class InMemoryRoleActivationStore:
    """Same rules as the database store, without a database. Records its events.

    For the tests and a database-less demo of the auth module. As in the database store,
    an activation that is due when its session ends is closed as expired at its expiry."""

    rows: list[_Row] = field(default_factory=list)
    events: list[RecordedEvent] = field(default_factory=list)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def using(self, db: AsyncSession) -> "InMemoryRoleActivationStore":
        return self

    def _open_rows(self, session_id: str) -> list[_Row]:
        return [r for r in self.rows if r.session_id == session_id and r.ended_at is None]

    def _close(
        self,
        row: _Row,
        session: AuthSession | None,
        reason: RoleActivationEndReason,
        at: datetime,
        actor_id: str,
        now: datetime,
        ended: bool = False,
    ) -> None:
        """``ended``: the session itself ends, so nothing of it remains."""
        row.ended_at, row.end_reason = at, reason
        remaining = [r.open() for r in self._open_rows(row.session_id)]
        if ended or reason is RoleActivationEndReason.SESSION_ENDED:
            active: frozenset[Role] = frozenset()
        elif session is not None:
            active = roles_of(session, remaining, now)
        else:
            active = remaining_roles(remaining, now)
        self._emit(
            EXPIRED if reason is RoleActivationEndReason.EXPIRED else DEACTIVATED,
            row,
            reason,
            active,
            actor_id,
            now,
        )

    def _emit(
        self,
        event_type: str,
        row: _Row,
        reason: RoleActivationReason | RoleActivationEndReason,
        active: Iterable[Role],
        actor_id: str,
        now: datetime,
    ) -> None:
        payload = event_payload(
            session_id=row.session_id,
            activation=row.open(),
            reason=reason,
            active_after=active,
            at=now,
        )
        self.events.append(RecordedEvent(event_type, row.user_id, actor_id, payload))

    def _tidy(self, session: AuthSession, now: datetime) -> None:
        for row in self._open_rows(session.session_id):
            if row.expires_at <= now:
                self._close(
                    row, session, RoleActivationEndReason.EXPIRED, row.expires_at, SYSTEM_ACTOR, now
                )
            elif row.role not in session.eligible_roles:
                self._close(
                    row, session, RoleActivationEndReason.INELIGIBLE, now, SYSTEM_ACTOR, now
                )

    def _insert(
        self,
        session: AuthSession,
        role: Role,
        reason: RoleActivationReason,
        now: datetime,
        expires_at: datetime,
        justification: str | None,
        ticket_id: str | None,
    ) -> _Row:
        row = _Row(
            uuid.uuid4(),
            session.user_id,
            session.session_id,
            role,
            reason,
            now,
            expires_at,
            justification,
            ticket_id,
        )
        self.rows.append(row)
        active = roles_of(session, [r.open() for r in self._open_rows(session.session_id)], now)
        self._emit(ACTIVATED, row, reason, active, session.user_id, now)
        return row

    def _elsewhere(
        self, session: AuthSession, live: frozenset[str], now: datetime
    ) -> frozenset[Role]:
        held: set[Role] = set()
        for row in [r for r in self.rows if r.user_id == session.user_id and r.ended_at is None]:
            if row.session_id == session.session_id:
                continue
            if row.expires_at <= now:
                self._close(
                    row, None, RoleActivationEndReason.EXPIRED, row.expires_at, SYSTEM_ACTOR, now
                )
            elif row.session_id not in live:
                self._close(
                    row, None, RoleActivationEndReason.SESSION_ENDED, now, SYSTEM_ACTOR, now
                )
            else:
                held.add(row.role)
        return frozenset(held)

    async def open_default(
        self,
        session: AuthSession,
        role: Role,
        expires_at: datetime,
        now: datetime,
        live: frozenset[str],
    ) -> OpenActivation | None:
        async with self._lock:
            if conflicts_with(role, self._elsewhere(session, live, now)):
                return None
            return self._insert(
                session, role, RoleActivationReason.DEFAULT, now, expires_at, None, None
            ).open()

    async def current(self, session: AuthSession, now: datetime) -> tuple[OpenActivation, ...]:
        async with self._lock:
            self._tidy(session, now)
            return tuple(r.open() for r in self._open_rows(session.session_id))

    async def activate(
        self,
        session: AuthSession,
        request: ActivationRequest,
        now: datetime,
        decide: Decide,
        live: frozenset[str],
    ) -> OpenActivation | ActivationCheck:
        async with self._lock:
            self._tidy(session, now)
            open_now = [r.open() for r in self._open_rows(session.session_id)]
            check = decide(roles_of(session, open_now, now), self._elsewhere(session, live, now))
            if not check:
                return check
            row = self._insert(
                session,
                request.role,
                RoleActivationReason.REQUESTED,
                now,
                request.expires_at,
                request.justification,
                request.ticket_id,
            )
            return row.open()

    async def record_refusal(
        self, session: AuthSession, role: Role, reason: str, now: datetime
    ) -> None:
        self.events.append(
            RecordedEvent(
                REFUSED,
                session.user_id,
                session.user_id,
                refusal_payload(session, role, reason, now),
            )
        )

    async def deactivate(
        self, session: AuthSession, role: Role, now: datetime
    ) -> OpenActivation | None:
        async with self._lock:
            self._tidy(session, now)
            for row in self._open_rows(session.session_id):
                if row.role is role:
                    self._close(
                        row, session, RoleActivationEndReason.DEACTIVATED, now, session.user_id, now
                    )
                    return row.open()
            return None

    async def end_session(self, session: AuthSession, now: datetime, actor_id: str) -> int:
        async with self._lock:
            rows = self._open_rows(session.session_id)
            for row in rows:
                if row.expires_at <= now:
                    expired = RoleActivationEndReason.EXPIRED
                    self._close(row, None, expired, row.expires_at, SYSTEM_ACTOR, now, ended=True)
                else:
                    self._close(
                        row, None, RoleActivationEndReason.SESSION_ENDED, now, actor_id, now
                    )
            return len(rows)

    async def sweep(self, now: datetime) -> int:
        async with self._lock:
            due = [r for r in self.rows if r.ended_at is None and r.expires_at <= now]
            for row in due:
                self._close(
                    row, None, RoleActivationEndReason.EXPIRED, row.expires_at, SYSTEM_ACTOR, now
                )
            return len(due)

    async def history(self, query: HistoryQuery, now: datetime) -> list[RoleActivation]:
        async with self._lock:
            rows = [
                r
                for r in self.rows
                if (query.user_id is None or r.user_id == query.user_id)
                and (not query.active_only or (r.ended_at is None and r.expires_at > now))
                and (query.before is None or (r.started_at, r.id) < query.before)
            ]
            rows.sort(key=lambda r: (r.started_at, r.id), reverse=True)
            return [r.contract() for r in rows[: query.limit]]


type TransactionFactory = Callable[[], AbstractAsyncContextManager[AsyncSession]]


@asynccontextmanager
async def default_transaction() -> AsyncIterator[AsyncSession]:
    """Its own transaction on the API's engine: committed on success."""
    async with AsyncSession(get_engine(), expire_on_commit=False) as session, session.begin():
        yield session


def _open(row: ActivationRow) -> OpenActivation:
    return OpenActivation(
        id=row.id,
        role=Role(row.role),
        reason=row.reason,
        started_at=row.started_at,
        expires_at=row.expires_at,
        ticket_id=row.ticket_id,
    )


def _contract(row: ActivationRow) -> RoleActivation:
    return RoleActivation(
        id=str(row.id),
        user_id=row.user_id,
        role=Role(row.role),
        reason=row.reason,
        session_id=str(row.session_id),
        started_at=row.started_at,
        expires_at=row.expires_at,
        ended_at=row.ended_at,
        end_reason=row.end_reason,
        justification=row.justification,
        ticket_id=row.ticket_id,
    )


@dataclass
class DbRoleActivationStore:
    """``role_activations`` (migration 0016) with its events in the same transaction."""

    transaction: TransactionFactory = default_transaction

    def using(self, db: AsyncSession) -> "DbRoleActivationStore":
        """The store on the request's own session. Each change is committed before the
        route answers, so the next request sees it."""

        @asynccontextmanager
        async def on_request_session() -> AsyncIterator[AsyncSession]:
            yield db
            await db.commit()

        return DbRoleActivationStore(transaction=on_request_session)

    @staticmethod
    async def _lock(db: AsyncSession, user_id: str) -> None:
        await db.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": LOCK_PREFIX + user_id},
        )

    @staticmethod
    def _emit(
        db: AsyncSession,
        event_type: str,
        user_id: str,
        actor_id: str,
        payload: dict[str, JsonValue],
    ) -> None:
        db.add(
            OutboxEvent(
                event_type=event_type,
                aggregate_type="user",
                aggregate_id=user_id,
                actor_id=actor_id,
                payload=payload,
            )
        )

    @staticmethod
    async def _open_rows(db: AsyncSession, session_id: UUID) -> list[ActivationRow]:
        rows = await db.scalars(
            select(ActivationRow)
            .where(ActivationRow.session_id == session_id, ActivationRow.ended_at.is_(None))
            .order_by(ActivationRow.started_at)
            .execution_options(populate_existing=True)
        )
        return list(rows)

    async def _close(
        self,
        db: AsyncSession,
        row: ActivationRow,
        reason: RoleActivationEndReason,
        at: datetime,
        actor_id: str,
        now: datetime,
        active_after: Iterable[Role] | None,
    ) -> bool:
        """Close ``row`` if it is still open. ``False`` when a parallel request did.
        ``active_after`` ``None``: the session is not at hand, so its remaining open
        activations are read (``remaining_roles``).

        The event is written as KNOTS' own bookkeeping (``vibesoar_db.rls.system_writes``),
        whatever the transaction's scope: ending a privilege is never refused because the
        person no longer sees the work item that justified it, nor because the person's
        transaction declares the person while the closure is KNOTS' (``vibesoar``,
        migration 0040, FT-080). The actor stays the one given (the person for their own
        deactivation or sign-out, ``vibesoar`` for expiries); ids and times come from the
        row, never from input."""
        closed = await db.execute(
            update(ActivationRow)
            .where(ActivationRow.id == row.id, ActivationRow.ended_at.is_(None))
            .values(ended_at=at, end_reason=reason)
            .returning(ActivationRow.id)
            .execution_options(synchronize_session=False)
        )
        if closed.scalar_one_or_none() is None:
            return False
        event = EXPIRED if reason is RoleActivationEndReason.EXPIRED else DEACTIVATED
        if active_after is None:
            others = await self._open_rows(db, row.session_id)
            active_after = remaining_roles((_open(r) for r in others if r.id != row.id), now)
        payload = event_payload(
            session_id=str(row.session_id),
            activation=_open(row),
            reason=reason,
            active_after=active_after,
            at=now,
        )
        async with system_writes(db):
            self._emit(db, event, row.user_id, actor_id, payload)
        return True

    async def _tidy(
        self, db: AsyncSession, session: AuthSession, now: datetime
    ) -> list[OpenActivation]:
        """Close the session's due and ineligible rows; the rest, still open."""
        rows = await self._open_rows(db, session_uuid(session))
        keep = [r for r in rows if r.expires_at > now and Role(r.role) in session.eligible_roles]
        active = roles_of(session, [_open(r) for r in keep], now)
        for row in rows:
            if row.expires_at <= now:
                await self._close(
                    db,
                    row,
                    RoleActivationEndReason.EXPIRED,
                    row.expires_at,
                    SYSTEM_ACTOR,
                    now,
                    active,
                )
            elif Role(row.role) not in session.eligible_roles:
                await self._close(
                    db, row, RoleActivationEndReason.INELIGIBLE, now, SYSTEM_ACTOR, now, active
                )
        return [_open(r) for r in keep]

    async def _insert(
        self,
        db: AsyncSession,
        session: AuthSession,
        existing: Sequence[OpenActivation],
        role: Role,
        reason: RoleActivationReason,
        now: datetime,
        expires_at: datetime,
        justification: str | None,
        ticket_id: str | None,
    ) -> OpenActivation:
        row = ActivationRow(
            id=uuid.uuid4(),
            user_id=session.user_id,
            role=role.value,
            session_id=session_uuid(session),
            reason=reason,
            started_at=now,
            expires_at=expires_at,
            justification=justification,
            ticket_id=ticket_id,
        )
        db.add(row)
        await db.flush()
        opened = _open(row)
        active = roles_of(session, [*existing, opened], now)
        payload = event_payload(
            session_id=session.session_id,
            activation=opened,
            reason=reason,
            active_after=active,
            at=now,
        )
        self._emit(db, ACTIVATED, session.user_id, session.user_id, payload)
        return opened

    async def _elsewhere(
        self, db: AsyncSession, session: AuthSession, live: frozenset[str], now: datetime
    ) -> frozenset[Role]:
        """Roles the person holds in their other live sessions. Open rows of sessions that
        ended without a sign-out (an API restart) are closed on the way."""
        rows = await db.scalars(
            select(ActivationRow)
            .where(
                ActivationRow.user_id == session.user_id,
                ActivationRow.session_id != session_uuid(session),
                ActivationRow.ended_at.is_(None),
            )
            .execution_options(populate_existing=True)
        )
        held: set[Role] = set()
        for row in list(rows):
            if row.expires_at <= now:
                await self._close(
                    db,
                    row,
                    RoleActivationEndReason.EXPIRED,
                    row.expires_at,
                    SYSTEM_ACTOR,
                    now,
                    None,
                )
            elif str(row.session_id) not in live:
                await self._close(
                    db, row, RoleActivationEndReason.SESSION_ENDED, now, SYSTEM_ACTOR, now, ()
                )
            else:
                held.add(Role(row.role))
        return frozenset(held)

    async def open_default(
        self,
        session: AuthSession,
        role: Role,
        expires_at: datetime,
        now: datetime,
        live: frozenset[str],
    ) -> OpenActivation | None:
        async with self.transaction() as db:
            await self._lock(db, session.user_id)
            if conflicts_with(role, await self._elsewhere(db, session, live, now)):
                return None
            return await self._insert(
                db, session, (), role, RoleActivationReason.DEFAULT, now, expires_at, None, None
            )

    async def current(self, session: AuthSession, now: datetime) -> tuple[OpenActivation, ...]:
        """The session's open activations. The common case, every row unexpired and
        still eligible, needs no write and no lock."""
        async with self.transaction() as db:
            rows = await self._open_rows(db, session_uuid(session))
            nothing_to_tidy = all(
                r.expires_at > now and Role(r.role) in session.eligible_roles for r in rows
            )
            if nothing_to_tidy:
                return tuple(_open(r) for r in rows)
            await self._lock(db, session.user_id)
            return tuple(await self._tidy(db, session, now))

    async def activate(
        self,
        session: AuthSession,
        request: ActivationRequest,
        now: datetime,
        decide: Decide,
        live: frozenset[str],
    ) -> OpenActivation | ActivationCheck:
        async with self.transaction() as db:
            await self._lock(db, session.user_id)
            existing = await self._tidy(db, session, now)
            elsewhere = await self._elsewhere(db, session, live, now)
            check = decide(roles_of(session, existing, now), elsewhere)
            if not check:
                return check
            return await self._insert(
                db,
                session,
                existing,
                request.role,
                RoleActivationReason.REQUESTED,
                now,
                request.expires_at,
                request.justification,
                request.ticket_id,
            )

    async def record_refusal(
        self, session: AuthSession, role: Role, reason: str, now: datetime
    ) -> None:
        async with self.transaction() as db:
            db.add(
                OutboxEvent(
                    event_type=REFUSED,
                    aggregate_type="user",
                    aggregate_id=session.user_id,
                    actor_id=session.user_id,
                    payload=refusal_payload(session, role, reason, now),
                    activity_processed_at=now,
                )
            )

    async def deactivate(
        self, session: AuthSession, role: Role, now: datetime
    ) -> OpenActivation | None:
        async with self.transaction() as db:
            await self._lock(db, session.user_id)
            existing = await self._tidy(db, session, now)
            target = next((a for a in existing if a.role is role), None)
            if target is None:
                return None
            rest = [a for a in existing if a.id != target.id]
            row = await db.get(ActivationRow, target.id)
            if row is None:
                return None
            closed = await self._close(
                db,
                row,
                RoleActivationEndReason.DEACTIVATED,
                now,
                session.user_id,
                now,
                roles_of(session, rest, now),
            )
            return target if closed else None

    async def end_session(self, session: AuthSession, now: datetime, actor_id: str) -> int:
        async with self.transaction() as db:
            await self._lock(db, session.user_id)
            rows = await self._open_rows(db, session_uuid(session))
            count = 0
            for row in rows:
                reason = (
                    RoleActivationEndReason.EXPIRED
                    if row.expires_at <= now
                    else RoleActivationEndReason.SESSION_ENDED
                )
                at = row.expires_at if reason is RoleActivationEndReason.EXPIRED else now
                actor = SYSTEM_ACTOR if reason is RoleActivationEndReason.EXPIRED else actor_id
                count += await self._close(db, row, reason, at, actor, now, ())
            return count

    async def sweep(self, now: datetime) -> int:
        async with self.transaction() as db:
            rows = await db.scalars(
                select(ActivationRow)
                .where(ActivationRow.ended_at.is_(None), ActivationRow.expires_at <= now)
                .order_by(ActivationRow.expires_at)
                .limit(500)
            )
            count = 0
            for row in list(rows):
                count += await self._close(
                    db,
                    row,
                    RoleActivationEndReason.EXPIRED,
                    row.expires_at,
                    SYSTEM_ACTOR,
                    now,
                    None,
                )
            return count

    async def history(self, query: HistoryQuery, now: datetime) -> list[RoleActivation]:
        async with self.transaction() as db:
            stmt = select(ActivationRow)
            if query.user_id is not None:
                stmt = stmt.where(ActivationRow.user_id == query.user_id)
            if query.active_only:
                stmt = stmt.where(ActivationRow.ended_at.is_(None), ActivationRow.expires_at > now)
            if query.before is not None:
                started, row_id = query.before
                stmt = stmt.where(
                    or_(
                        ActivationRow.started_at < started,
                        (ActivationRow.started_at == started) & (ActivationRow.id < row_id),
                    )
                )
            stmt = stmt.order_by(ActivationRow.started_at.desc(), ActivationRow.id.desc())
            rows = list(await db.scalars(stmt.limit(query.limit)))
            if query.reader_id is not None:
                self._emit_read(db, query, len(rows), now)
            return [_contract(r) for r in rows]

    @staticmethod
    def _emit_read(db: AsyncSession, query: HistoryQuery, count: int, now: datetime) -> None:
        """Another person's activations are audit data: the read is audited (NFR-06),
        and never shown in an activity feed."""
        reader = query.reader_id or SYSTEM_ACTOR
        payload: dict[str, JsonValue] = {
            "userId": query.user_id,
            "activeOnly": query.active_only,
            "count": count,
            "audit": {"outcome": "success"},
        }
        db.add(
            OutboxEvent(
                event_type=READ,
                aggregate_type="user",
                aggregate_id=query.user_id or "*",
                actor_id=reader,
                payload=payload,
                activity_processed_at=now,
            )
        )
