"""The lease of a kernel (ND6): a PostgreSQL advisory lock plus a heartbeat in
``kernel_leases`` (TTL 15 s, migration 0027).

One worker process holds a kernel's lease, runs the kernel, and serves its
``kernel_calls``; every other process calls through the queue. The lease has two parts:

- **The advisory lock** (session level, ``pg_try_advisory_lock(<namespace>, <key of the
  kernel id>)``) on one connection this process keeps open for its whole life. Only one
  session can hold it, and PostgreSQL releases it the moment that session ends, so a
  killed holder frees its kernels at once.
- **The row** in ``kernel_leases`` names the holder and carries the heartbeat, written on
  that same connection every ``VIBESOAR_KERNELS_HEARTBEAT_SECONDS``. The call queue's
  server and the database's guards answer calls only for a holder whose heartbeat is
  younger than 15 s.

**Taking a lease.** Only with the lock. With it, a row of another holder belongs to a
session that has ended (it held the lock as long as it was the holder): the row is
replaced by this holder's. Without the lock nothing is written. So a kernel moves within
one poll interval after its holder died, not only after the 15 s TTL.

**Losing a lease.** A heartbeat that fails, takes longer than two heartbeat intervals, or
finds its row gone loses the lease (and with a broken connection every lease): the host
stops those kernels at once, without waiting for a tick to finish. So does the call
queue refusing this holder (:meth:`PostgresLeases.forfeit`): the lease leaves this
process's view at once and its lock is given back, so it is never taken back from memory
before the next heartbeat; a new lease needs the lock again. A lease whose last
confirmed heartbeat is older than the TTL less one heartbeat interval counts as lost
before any statement says so (:meth:`PostgresLeases.valid`), so a holder cut off from the
database stops answering before another process may take over.

**Closing.** :meth:`PostgresLeases.aclose` leaves no row of this holder. It never cancels
a statement in flight (SQLAlchemy invalidates a connection whose statement is cancelled,
and the releases after it would find no session): it stops the heartbeat between two
beats, deletes the rows of the leases it holds, ends the session, and then deletes the
rows of leases it lost while their row still names it (a failed or slow heartbeat, a
forfeit, a failed release), each only with its lock, on a session of its own. Without
that, such a row would name a closed holder as live until its TTL ran out.

Logs carry kernel ids, the holder and error types only.
"""

import asyncio
import contextlib
import hashlib
import os
import re
import secrets
import socket
import time
from collections.abc import Callable
from typing import Final, Protocol

import structlog
from psycopg.errors import LockNotAvailable
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession

from vibesoar_layers.calls import LEASE_TTL

log = structlog.get_logger(__name__)

LOCK_NAMESPACE: Final = 0x4B4E4F54
"""``KNOT``: the first key of every kernel lease lock (the two-key form, so it never meets
the single-key ``hashtext`` locks of the signal and detection stores)."""
TTL_SECONDS: Final = LEASE_TTL.total_seconds()

LOCK_SQL: Final = text("SELECT pg_try_advisory_lock(:namespace, :key)")
UNLOCK_SQL: Final = text("SELECT pg_advisory_unlock(:namespace, :key)")
REPLACE_SQL: Final = text(
    "DELETE FROM kernel_leases WHERE kernel_id = :kernel_id AND holder <> :holder"
)
CLAIM_SQL: Final = text(
    "INSERT INTO kernel_leases (kernel_id, holder) VALUES (:kernel_id, :holder) "
    "ON CONFLICT (kernel_id) DO UPDATE SET heartbeat_at = now() "
    "WHERE kernel_leases.holder = :holder RETURNING kernel_id"
)
HEARTBEAT_SQL: Final = text(
    "UPDATE kernel_leases SET heartbeat_at = now() "
    "WHERE holder = :holder AND kernel_id = ANY(CAST(:ids AS text[])) RETURNING kernel_id"
)
RELEASE_SQL: Final = text(
    "DELETE FROM kernel_leases WHERE kernel_id = :kernel_id AND holder = :holder"
)
MINE_SQL: Final = text(
    "SELECT kernel_id FROM kernel_leases "
    "WHERE holder = :holder AND kernel_id = ANY(CAST(:ids AS text[]))"
)
LOCK_TIMEOUT_SQL: Final = text("SELECT set_config('lock_timeout', :timeout, true)")
LOCK_WAIT_SQL: Final = text("SELECT pg_advisory_lock(:namespace, :key)")
HOLDER_SQL: Final = text(
    "SELECT holder FROM kernel_leases WHERE kernel_id = :kernel_id "
    "AND heartbeat_at > now() - make_interval(secs => :ttl)"
)


def lock_key(kernel_id: str) -> int:
    """The second key of a kernel's lock: 32 bits of the SHA-256 of its id, signed."""
    digest = hashlib.sha256(b"knots-kernel-lease:" + kernel_id.encode()).digest()
    return int.from_bytes(digest[:4], "big", signed=True)


def holder_name(configured: str | None = None) -> str:
    """``worker:<host>:<pid>:<random>``: unique even when a container restarts with the
    same host name and pid."""
    if configured is not None:
        return configured
    host = re.sub(r"[^a-z0-9_.-]+", "-", socket.gethostname().lower()).strip("-.") or "host"
    return f"worker:{host}:{os.getpid()}:{secrets.token_hex(3)}"[:128]


Lost = Callable[[frozenset[str]], None]


class Leases(Protocol):
    holder: str

    async def start(self, on_lost: Lost) -> None: ...
    async def aclose(self) -> None: ...
    async def acquire(self, kernel_id: str) -> bool: ...
    async def release(self, kernel_id: str) -> None: ...
    def forfeit(self, kernel_ids: frozenset[str]) -> "asyncio.Task[None] | None": ...
    def held(self) -> frozenset[str]: ...
    def valid(self, kernel_id: str) -> bool: ...
    @property
    def healthy(self) -> bool: ...


class LocalLeases:
    """Every lease is this process's: one process, no database (tests, a single host)."""

    def __init__(self, holder: str = "worker:local:0") -> None:
        self.holder = holder
        self._held: set[str] = set()

    async def start(self, on_lost: Lost) -> None:
        return None

    async def aclose(self) -> None:
        self._held.clear()

    async def acquire(self, kernel_id: str) -> bool:
        self._held.add(kernel_id)
        return True

    async def release(self, kernel_id: str) -> None:
        self._held.discard(kernel_id)

    def forfeit(self, kernel_ids: frozenset[str]) -> "asyncio.Task[None] | None":
        self._held -= kernel_ids
        return None

    def held(self) -> frozenset[str]:
        return frozenset(self._held)

    def valid(self, kernel_id: str) -> bool:
        return kernel_id in self._held

    @property
    def healthy(self) -> bool:
        return True


class PostgresLeases:
    """The leases of this process, on one connection of ``engine`` held for its life.
    ``engine`` connects as ``app_rw`` (``kernel_leases`` has no row security)."""

    _written: set[str]
    """Kernels whose row this instance wrote and no statement of it has deleted."""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        holder: str,
        heartbeat_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.holder = holder
        self._engine = engine
        self._heartbeat = heartbeat_seconds
        self._clock = clock
        self._connection: AsyncConnection | None = None
        self._lock = asyncio.Lock()
        self._held: set[str] = set()
        self._written = set()
        self._confirmed: float = 0.0
        self._task: asyncio.Task[None] | None = None
        self._forfeits: set[asyncio.Task[None]] = set()
        self._on_lost: Lost = lambda _ids: None
        self._healthy = False

    @property
    def healthy(self) -> bool:
        return self._healthy

    def held(self) -> frozenset[str]:
        return frozenset(self._held)

    def valid(self, kernel_id: str) -> bool:
        fresh = self._clock() - self._confirmed < TTL_SECONDS - self._heartbeat
        return kernel_id in self._held and fresh

    async def start(self, on_lost: Lost) -> None:
        self._on_lost = on_lost
        if self._task is None:
            self._task = asyncio.create_task(self._beat(), name="kernel-lease-heartbeat")

    async def aclose(self) -> None:
        """Stop the heartbeat between two statements, never in one, then give every lease
        back and sweep the rows left."""
        task, self._task = self._task, None
        if task is not None:
            async with self._lock:
                task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        for forfeit in list(self._forfeits):
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await forfeit
        for kernel_id in sorted(self._held):
            with contextlib.suppress(SQLAlchemyError, OSError):
                await self.release(kernel_id)
        await self._drop()
        await self._sweep()

    async def _sweep(self) -> None:
        """Delete the rows this instance wrote that no release deleted. Only with the lock,
        as in :meth:`acquire`: a session that holds it (another process of the same
        holder name) keeps its row; waiting for it is bounded by ``lock_timeout``, which
        also lets this instance's own ended session leave the server first. A row of
        another holder is never touched (the ``holder`` filter). After the TTL the row is
        dead anyway, so the sweep waits no longer than that. Its connection never goes back
        to the pool with a lock or a timeout set."""
        left, self._written = sorted(self._written), set()
        if not left:
            return
        swept: list[str] = []
        kept = 0
        connection: AsyncConnection | None = None
        try:
            async with asyncio.timeout(TTL_SECONDS):
                connection = await self._engine.connect()
                async with connection.begin():
                    found = await connection.execute(MINE_SQL, {"holder": self.holder, "ids": left})
                    mine = sorted(str(r[0]) for r in found)
                for kernel_id in mine:
                    params = {"namespace": LOCK_NAMESPACE, "key": lock_key(kernel_id)}
                    try:
                        async with connection.begin():
                            timeout = f"{int(2 * self._heartbeat * 1000)}ms"
                            await connection.execute(LOCK_TIMEOUT_SQL, {"timeout": timeout})
                            await connection.execute(LOCK_WAIT_SQL, params)
                            await connection.execute(
                                RELEASE_SQL, {"kernel_id": kernel_id, "holder": self.holder}
                            )
                            await connection.execute(UNLOCK_SQL, params)
                    except DBAPIError as error:
                        if not isinstance(error.orig, LockNotAvailable):
                            raise
                        kept += 1
                    else:
                        swept.append(kernel_id)
        except (SQLAlchemyError, OSError, TimeoutError) as error:
            log.warning(
                "kernels.lease_sweep_failed",
                left=len(left),
                swept=len(swept),
                error=type(error).__name__,
            )
        else:
            if swept or kept:
                log.info("kernels.lease_swept", kernels=swept, kept=kept, holder=self.holder)
        finally:
            if connection is not None:
                with contextlib.suppress(Exception):
                    await connection.invalidate()
                with contextlib.suppress(Exception):
                    await connection.close()

    async def _open(self) -> AsyncConnection:
        if self._connection is None or self._connection.closed or self._connection.invalidated:
            self._connection = await self._engine.connect()
            self._held.clear()
        return self._connection

    async def _drop(self) -> None:
        """Close the session: PostgreSQL releases every lock it held."""
        connection, self._connection = self._connection, None
        self._healthy = False
        if connection is not None:
            with contextlib.suppress(Exception):
                await connection.invalidate()
            with contextlib.suppress(Exception):
                await connection.close()

    async def acquire(self, kernel_id: str) -> bool:
        """Take the lease if its lock is free (or already this session's). A claim that
        finds no row cannot happen while the lock is held; if it does, the lock is given
        back: never a lease held by half."""
        if kernel_id in self._held:
            return True
        params = {"namespace": LOCK_NAMESPACE, "key": lock_key(kernel_id)}
        async with self._lock:
            try:
                connection = await self._open()
                async with connection.begin():
                    got = (await connection.execute(LOCK_SQL, params)).scalar_one()
                if not got:
                    return False
                async with connection.begin():
                    ids = {"kernel_id": kernel_id, "holder": self.holder}
                    replaced = await connection.execute(REPLACE_SQL, ids)
                    claimed = (await connection.execute(CLAIM_SQL, ids)).one_or_none()
                if claimed is None:
                    async with connection.begin():
                        await connection.execute(UNLOCK_SQL, params)
                    return False
            except (SQLAlchemyError, OSError) as error:
                log.warning(
                    "kernels.lease_acquire_failed", kernel_id=kernel_id, error=type(error).__name__
                )
                await self._drop()
                return False
            if not self._held:
                self._confirmed = self._clock()
            self._held.add(kernel_id)
            self._written.add(kernel_id)
            self._healthy = True
            log.info(
                "kernels.lease_acquired",
                kernel_id=kernel_id,
                holder=self.holder,
                replaced=replaced.rowcount > 0,
            )
            return True

    async def release(self, kernel_id: str) -> None:
        if kernel_id not in self._held:
            return
        self._held.discard(kernel_id)
        params = {"namespace": LOCK_NAMESPACE, "key": lock_key(kernel_id)}
        async with self._lock:
            connection = self._connection
            if connection is None or connection.closed or connection.invalidated:
                return
            try:
                async with connection.begin():
                    await connection.execute(
                        RELEASE_SQL, {"kernel_id": kernel_id, "holder": self.holder}
                    )
                    await connection.execute(UNLOCK_SQL, params)
            except (SQLAlchemyError, OSError) as error:
                log.warning(
                    "kernels.lease_release_failed", kernel_id=kernel_id, error=type(error).__name__
                )
                await self._drop()
            else:
                self._written.discard(kernel_id)

    def forfeit(self, kernel_ids: frozenset[str]) -> "asyncio.Task[None] | None":
        """Leases this process learnt elsewhere it no longer holds (the call queue's
        ``claim`` or answer refused): they leave :meth:`held` and :meth:`valid` at once,
        before anything awaits, so no later :meth:`acquire` counts them from memory; a
        new one takes the lock again. Their locks are given back on the same session in
        the returned task (none if nothing was held). A session that fails there has
        ended: every lease is lost, as with a failed heartbeat."""
        gone = kernel_ids & self._held
        if not gone:
            return None
        self._held -= gone
        connection = self._connection
        if connection is None:
            return None
        task = asyncio.create_task(self._unlock(gone, connection), name="kernel-lease-forfeit")
        self._forfeits.add(task)
        task.add_done_callback(self._forfeits.discard)
        return task

    async def _unlock(self, kernel_ids: frozenset[str], connection: AsyncConnection) -> None:
        """Unlock once per lease on the session that took it. Session locks stack, so an
        :meth:`acquire` between the forfeit and this unlock leaves the lock held once, as
        it should; a session that has ended since took its locks with it."""
        lost: frozenset[str] = frozenset()
        async with self._lock:
            if self._connection is not connection or connection.closed or connection.invalidated:
                return
            try:
                async with asyncio.timeout(2 * self._heartbeat):
                    async with connection.begin():
                        for kernel_id in sorted(kernel_ids):
                            await connection.execute(
                                UNLOCK_SQL,
                                {"namespace": LOCK_NAMESPACE, "key": lock_key(kernel_id)},
                            )
            except (SQLAlchemyError, OSError, TimeoutError) as error:
                log.warning(
                    "kernels.lease_forfeit_failed",
                    forfeited=len(kernel_ids),
                    held=len(self._held),
                    error=type(error).__name__,
                )
                lost = frozenset(self._held)
                self._held.clear()
                await self._drop()
            else:
                log.info("kernels.lease_forfeited", kernels=sorted(kernel_ids), holder=self.holder)
        if lost:
            log.warning("kernels.lease_lost", kernels=sorted(lost), holder=self.holder)
            self._on_lost(lost)

    async def heartbeat(self) -> frozenset[str]:
        """One heartbeat for every held lease; returns the leases lost by it. A lease whose
        row is gone leaves no row of this holder to delete; a lease forfeited meanwhile is
        not lost again."""
        if not self._held:
            self._confirmed = self._clock()
            return frozenset()
        ids = sorted(self._held)
        async with self._lock:
            try:
                connection = self._connection
                if connection is None or connection.closed or connection.invalidated:
                    raise OSError("the lease connection is closed")
                async with asyncio.timeout(2 * self._heartbeat):
                    async with connection.begin():
                        rows = await connection.execute(
                            HEARTBEAT_SQL, {"holder": self.holder, "ids": ids}
                        )
                        alive = {str(r[0]) for r in rows}
            except (SQLAlchemyError, OSError, TimeoutError) as error:
                log.warning(
                    "kernels.lease_heartbeat_failed", held=len(ids), error=type(error).__name__
                )
                lost = frozenset(self._held)
                self._held.clear()
                await self._drop()
                return lost
        gone = set(ids) - alive
        self._written -= gone
        lost = frozenset(gone) & self._held
        self._held -= lost
        self._confirmed = self._clock()
        self._healthy = True
        for kernel_id in lost:
            await self.release_lock(kernel_id)
        return lost

    async def release_lock(self, kernel_id: str) -> None:
        params = {"namespace": LOCK_NAMESPACE, "key": lock_key(kernel_id)}
        async with self._lock:
            connection = self._connection
            if connection is None or connection.closed or connection.invalidated:
                return
            with contextlib.suppress(SQLAlchemyError, OSError):
                async with connection.begin():
                    await connection.execute(UNLOCK_SQL, params)

    async def _beat(self) -> None:
        while True:
            await asyncio.sleep(self._heartbeat)
            lost = await self.heartbeat()
            if lost:
                log.warning("kernels.lease_lost", kernels=sorted(lost), holder=self.holder)
                self._on_lost(lost)


async def holder_of(session: AsyncSession, kernel_id: str) -> str | None:
    """The live holder of a kernel's lease, if any (a caller's fast check)."""
    row = (
        await session.execute(HOLDER_SQL, {"kernel_id": kernel_id, "ttl": TTL_SECONDS})
    ).one_or_none()
    return None if row is None else str(row[0])
