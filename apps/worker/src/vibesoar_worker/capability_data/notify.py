"""A Silver change, told to the Gold runtime (NB-034).

A Silver writer (the Silver notebooks' runtime, ND10) calls :func:`notify_silver_changed`
in the transaction that writes the records: ``pg_notify('knots_silver_changed',
'<dataset>@<source>')`` is delivered when that transaction commits, never before, and not
at all when it rolls back. The process that holds a capability's Gold lease listens
(:class:`SilverListener`) and ticks the Gold kernels whose declared inputs cover the
dataset. A payload names a dataset and a source, never a key or a value.

Notifications sent while the listener is down are lost: on every (re)connect the listener
reports ``None`` (everything may have changed), and the Gold schedule (``kernels.schedule``)
bounds what a lost notification costs.
"""

import asyncio
import contextlib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final

import psycopg
import structlog
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_layers.calls import Connect

log = structlog.get_logger(__name__)

SILVER_CHANNEL: Final = "knots_silver_changed"
_DATASET: Final = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SOURCE: Final = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_NOTIFY: Final = text("SELECT pg_notify(:channel, :payload)")


@dataclass(frozen=True)
class SilverChange:
    """One Silver dataset of one source changed (``silver.<dataset>``)."""

    dataset: str
    """The dataset name, without ``silver.``."""
    source: str

    def __post_init__(self) -> None:
        if not _DATASET.fullmatch(self.dataset) or not _SOURCE.fullmatch(self.source):
            msg = "a Silver change names a dataset and a source"
            raise ValueError(msg)

    @property
    def ref(self) -> str:
        return f"silver.{self.dataset}"

    def payload(self) -> str:
        return f"{self.dataset}@{self.source}"

    @classmethod
    def parse(cls, payload: str) -> "SilverChange | None":
        dataset, separator, source = payload.partition("@")
        if not separator:
            return None
        try:
            return cls(dataset, source)
        except ValueError:
            return None


async def notify_silver_changed(session: AsyncSession, changes: Iterable[SilverChange]) -> None:
    """Tell the Gold runtime, when this transaction commits, which Silver datasets of which
    sources it wrote."""
    for change in sorted(set(changes), key=SilverChange.payload):
        await session.execute(_NOTIFY, {"channel": SILVER_CHANNEL, "payload": change.payload()})


OnChange = Callable[[SilverChange | None], None]


class SilverListener:
    """One ``LISTEN knots_silver_changed`` connection. ``on_change(None)`` after every
    (re)connect: changes may have been missed."""

    def __init__(
        self, connect: Connect, on_change: OnChange, *, retry_seconds: float = 1.0
    ) -> None:
        self._connect = connect
        self._on_change = on_change
        self._retry = retry_seconds
        self._task: asyncio.Task[None] | None = None
        self._connected = asyncio.Event()

    @property
    def connected(self) -> bool:
        return self._connected.is_set()

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="listen:silver")

    async def wait_connected(self, seconds: float) -> bool:
        try:
            await asyncio.wait_for(self._connected.wait(), seconds)
        except TimeoutError:
            return False
        return True

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._connected.clear()

    async def _run(self) -> None:
        while True:
            try:
                connection = await self._connect()
                async with connection:
                    await connection.execute(
                        sql.SQL("LISTEN {}").format(sql.Identifier(SILVER_CHANNEL))
                    )
                    self._connected.set()
                    self._on_change(None)
                    async for note in connection.notifies():
                        change = SilverChange.parse(note.payload)
                        if change is not None:
                            self._on_change(change)
            except (psycopg.Error, OSError) as error:
                log.warning("gold.silver_listener_down", error=type(error).__name__)
            finally:
                self._connected.clear()
            await asyncio.sleep(self._retry)


__all__ = [
    "SILVER_CHANNEL",
    "SilverChange",
    "SilverListener",
    "notify_silver_changed",
]
