"""The conformance suite: every case of ADR 0019 section 5.3, against one harness.

:func:`run_suite` runs the cases in a fixed order, each with its own source (so seals
never collide), and returns one :class:`~vibesoar_contracts.layers.ConformanceCaseResult`
per case: passed or not, the duration, and a message of **codes and counts only**. An
exception inside a case fails that case with ``error:<ExceptionType>``; its message is
never copied, because it could quote a value.

The rows the suite writes are synthetic and fictional, and carry marker values in their
payload, entity ids and transport ids (:data:`MARKERS`). ``no_values_in_logs`` runs last
and fails if any log line written while the suite ran (structlog and the standard
``logging``) or any case message shows a marker.

What each case does and when it passes: ``README.md`` in this folder.
"""

import contextlib
import logging
import time
import uuid
from collections.abc import Callable, Collection, Coroutine, MutableMapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from pydantic import JsonValue

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import (
    BronzeOutcome,
    BronzeStep,
    ConformanceCase,
    ConformanceCaseResult,
)
from vibesoar_layers.backend import BronzeRow, PurgeReport, Window
from vibesoar_layers.bronze import BronzeItem, hour_of, sha256_hex
from vibesoar_layers.conformance.harness import ConformanceHarness
from vibesoar_layers.export import EXPORT_FIELDS
from vibesoar_policy.classification import rank

C = ConformanceCase

ORDER: Final[tuple[ConformanceCase, ...]] = (
    C.SHIP_IDEMPOTENT,
    C.READ_BACK_HASH,
    C.CLASSIFICATION_CAP,
    C.TESTING_MARKED,
    C.OUTAGE_BOUNDED,
    C.PURGE_EFFECTIVE,
    C.LINKED_NOT_SHIPPED_TWICE,
    C.FIELD_ALLOWLIST,
    C.EGRESS_ONLY_INSTANCE,
    C.NO_VALUES_IN_LOGS,
)
"""Every case once; the outbound checks after every ship, the log check last."""

MARKERS: Final = (
    "CONFORMANCE-PAYLOAD-MARKER",
    "conformance.person",
    "CONFORMANCE-TRANSPORT",
)
"""Values that must never reach a log line or a report (LG13)."""

OUTAGE_SLACK_SECONDS: Final = 1.0
"""How much slower recording may be while the backend is down (a hot path that waited for
the backend would wait for a timeout of several seconds)."""
MAX_MESSAGE: Final = 300


class CaseFailed(Exception):  # noqa: N818 - named like the outcome it carries
    """A case's guarantee does not hold; ``code`` and counts only."""

    def __init__(self, code: str, **counts: int) -> None:
        self.code = code
        self.counts = counts
        detail = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        super().__init__(f"{code} ({detail})" if detail else code)


@dataclass(frozen=True, slots=True)
class SuiteRun:
    results: tuple[ConformanceCaseResult, ...]

    @property
    def passed(self) -> bool:
        return bool(self.results) and all(r.passed for r in self.results)

    def failed(self) -> list[ConformanceCase]:
        return [r.case for r in self.results if not r.passed]


def _payload(n: int) -> dict[str, JsonValue]:
    """Fictional: a documentation address and an ``.example`` mailbox, with markers."""
    return {
        "title": f"CONFORMANCE-PAYLOAD-MARKER sign-in {n}",
        "user": {"mail": "conformance.person@corp.example"},
        "ip": "198.51.100.23",
        "n": n,
    }


def _items(source: str, at: datetime, count: int, *, testing: bool = False) -> list[BronzeItem]:
    return [
        BronzeItem(
            id=uuid.uuid4(),
            source_id=source,
            event_kind="alert",
            occurred_at=at - timedelta(minutes=1),
            received_at=at,
            outcome=BronzeOutcome.EMITTED,
            step=BronzeStep.BUILTIN,
            transport_id=f"CONFORMANCE-TRANSPORT-{uuid.uuid4().hex[:12]}",
            payload=_payload(n),
            entity_ids=("user:conformance.person@corp.example", "ip:198.51.100.23"),
            connector_version=1,
            request_name="alerts",
            testing=testing,
        )
        for n in range(count)
    ]


def _above_cap(source: str, at: datetime, cap: Classification) -> list[BronzeRow]:
    """In-memory rows of every classification above the cap (``cid`` when the cap is
    ``cid``, which then is not above it)."""
    levels = [c for c in Classification if rank(c) > rank(cap)] or [Classification.CID]
    rows: list[BronzeRow] = []
    for n, level in enumerate(levels):
        data = f'{{"marker":"CONFORMANCE-PAYLOAD-MARKER","n":{n}}}'
        rows.append(
            BronzeRow(
                id=uuid.uuid4(),
                received_at=at,
                source_id=source,
                event_kind="alert",
                occurred_at=at - timedelta(minutes=1),
                payload_bytes=len(data.encode()),
                payload_sha256=sha256_hex(data.encode()),
                classification=level,
                outcome=BronzeOutcome.EMITTED,
                step=BronzeStep.BUILTIN,
                transport_id=f"CONFORMANCE-TRANSPORT-{n}",
                entity_ids=("user:conformance.person@corp.example",),
                payload=data,
            )
        )
    return rows


@dataclass(frozen=True, slots=True)
class _Clock:
    now: datetime
    retention_days: int

    @property
    def recent(self) -> datetime:
        """The middle of an hour that ended (sealable), within retention."""
        return hour_of(self.now) - timedelta(hours=3) + timedelta(minutes=10)

    @property
    def horizon(self) -> datetime:
        """The purge cutoff: what the daily purge drops anyway."""
        return self.now - timedelta(days=self.retention_days)

    @property
    def old(self) -> datetime:
        """A moment older than the retention, in a day the purge drops."""
        return self.horizon - timedelta(days=1, hours=6)


async def _recorded(h: ConformanceHarness, items: Sequence[BronzeItem]) -> list[BronzeRow]:
    rows = await h.record(items)
    if len(rows) != len(items):
        raise CaseFailed("not_recorded", expected=len(items), recorded=len(rows))
    return rows


def _shippable(h: ConformanceHarness, rows: Sequence[BronzeRow]) -> list[BronzeRow]:
    within = [r for r in rows if rank(r.classification) <= rank(h.cap)]
    if not within:
        raise CaseFailed("no_rows_within_cap", rows=len(rows))
    return within


async def _read_all(h: ConformanceHarness, source: str, window: Window) -> list[BronzeRow]:
    found: list[BronzeRow] = []
    async for batch in h.backend.read_batches(source, window, 500):
        found.extend(batch.rows)
    return found


async def ship_idempotent(h: ConformanceHarness, clock: _Clock) -> None:
    """The second ship is a retry: the crash came before ``shipped_at`` was set."""
    source = h.source(C.SHIP_IDEMPOTENT.value)
    rows = _shippable(h, await _recorded(h, _items(source, clock.recent, 3)))
    await h.backend.ship(rows)
    await h.backend.ship(rows)
    await h.mark_shipped(rows)
    held = await h.held([r.id for r in rows])
    missing = sum(1 for r in rows if r.id not in held)
    doubled = sum(1 for c in held.values() if c.copies != 1)
    if missing or doubled:
        raise CaseFailed("not_held_once", missing=missing, duplicated=doubled)


async def read_back_hash(h: ConformanceHarness, clock: _Clock) -> None:
    source = h.source(C.READ_BACK_HASH.value)
    rows = _shippable(h, await _recorded(h, _items(source, clock.recent, 3)))
    await h.backend.ship(rows)
    await h.mark_shipped(rows)
    hour = hour_of(clock.recent)
    await h.seal(source, hour)
    read = {r.id: r for r in await _read_all(h, source, Window(hour, hour + timedelta(hours=1)))}
    missing = sum(1 for r in rows if r.id not in read)
    differs = sum(
        1
        for r in rows
        if r.id in read
        and (
            read[r.id].payload_sha256 != r.payload_sha256
            or (
                read[r.id].payload is not None
                and sha256_hex(str(read[r.id].payload).encode("utf-8")) != r.payload_sha256
            )
        )
    )
    held = await h.held([r.id for r in rows])
    held_differs = sum(
        1 for r in rows if r.id in held and held[r.id].payload_sha256 != r.payload_sha256
    )
    if missing or differs or held_differs:
        raise CaseFailed("hash_differs", missing=missing, read=differs, held=held_differs)
    reconciliation = await h.backend.reconcile(source, hour)
    if not reconciliation.matches:
        raise CaseFailed(
            "reconciliation_mismatch",
            seal=reconciliation.seal_count if reconciliation.seal_count is not None else -1,
            backend=reconciliation.backend_count,
        )


async def classification_cap(h: ConformanceHarness, clock: _Clock) -> None:
    source = h.source(C.CLASSIFICATION_CAP.value)
    rows = _above_cap(source, clock.recent, h.cap)
    above = [r for r in rows if rank(r.classification) > rank(h.cap)]
    before = len(h.outbound())
    report = await h.backend.ship(rows)
    ids = {str(r.id) for r in above}
    carried = sum(1 for o in h.outbound()[before:] for i in o.ids if i in ids)
    held = await h.held([r.id for r in above])
    if report.refused != len(above) or carried or held:
        raise CaseFailed("above_cap_left", refused=report.refused, carried=carried, held=len(held))


async def field_allowlist(h: ConformanceHarness, clock: _Clock) -> None:
    """The failure counts field names only: the names come from code, never from a value."""
    source = h.source(C.FIELD_ALLOWLIST.value)
    rows = _shippable(h, await _recorded(h, _items(source, clock.recent, 2)))
    await h.backend.ship(rows)
    await h.mark_shipped(rows)
    allowed = frozenset(EXPORT_FIELDS)
    extra = {f for o in h.outbound() for f in o.fields if f not in allowed}
    if extra:
        raise CaseFailed("fields_outside_export_schema", fields=len(extra))
    if h.external and not h.outbound():
        raise CaseFailed("nothing_shipped")


async def purge_effective(h: ConformanceHarness, clock: _Clock) -> None:
    """The purge report holds counts only; the proof is that nothing can be read any more."""
    source = h.source(C.PURGE_EFFECTIVE.value)
    rows = _shippable(h, await _recorded(h, _items(source, clock.old, 2)))
    await h.backend.ship(rows)
    await h.mark_shipped(rows)
    counts_only: PurgeReport = await h.backend.purge(clock.horizon)
    del counts_only
    held = await h.held([r.id for r in rows])
    day = clock.old.replace(hour=0, minute=0, second=0, microsecond=0)
    read = await _read_all(h, source, Window(day, day + timedelta(days=1)))
    if held or read:
        raise CaseFailed("purged_rows_readable", held=len(held), read=len(read))


async def linked_not_shipped_twice(h: ConformanceHarness, clock: _Clock) -> None:
    """The evidence (or the copy shipped before) must survive the local purge."""
    source = h.source(C.LINKED_NOT_SHIPPED_TWICE.value)
    rows = _shippable(h, await _recorded(h, _items(source, clock.old, 3)))
    await h.backend.ship(rows)
    await h.mark_shipped(rows)
    linked = rows[:2]
    await h.hold(linked)
    await h.purge_local(clock.horizon)
    spool = await h.spool(source)
    ids = {r.id for r in linked}
    in_spool = sum(1 for r in spool if r.id in ids)
    if spool:
        await h.backend.ship(spool)
        await h.mark_shipped(spool)
    held = await h.held(list(ids))
    copies = sum(c.copies for c in held.values())
    if in_spool or copies > len(ids):
        raise CaseFailed("evidence_shipped_again", in_spool=in_spool, copies=copies)
    if len(held) != len(ids):
        raise CaseFailed("evidence_lost", held=len(held), linked=len(ids))


async def outage_bounded(h: ConformanceHarness, clock: _Clock) -> None:
    """The intake must never see the backend fail. The ship during the outage is expected
    to fail: the backend is down, and the ship task retries later."""
    source = h.source(C.OUTAGE_BOUNDED.value)
    started = time.monotonic()
    await _recorded(h, _items(source, clock.old, 20))
    baseline = time.monotonic() - started
    spooled_before = len(await h.spool(source))
    calls_before = len(h.outbound())
    async with h.outage():
        started = time.monotonic()
        try:
            rows = await h.record(_items(source, clock.old + timedelta(minutes=1), 20))
        except Exception as error:
            raise CaseFailed("record_failed_in_outage") from error
        during = time.monotonic() - started
        calls_during = len(h.outbound()) - calls_before
        spool = await h.spool(source)
        with contextlib.suppress(Exception):
            await h.backend.ship(spool)
    if len(rows) != 20:
        raise CaseFailed("not_recorded", expected=20, recorded=len(rows))
    if calls_during:
        raise CaseFailed("record_called_backend", calls=calls_during)
    if during > baseline * 3 + OUTAGE_SLACK_SECONDS:
        raise CaseFailed("record_slowed", baseline_ms=int(baseline * 1000), ms=int(during * 1000))
    grown = len(spool) - spooled_before
    if h.external and grown < len(rows):
        raise CaseFailed("spool_not_grown", grown=grown, expected=len(rows))
    gaps_before = await h.gaps(source)
    await h.purge_local(clock.horizon)
    gaps = await h.gaps(source) - gaps_before
    expected = len(spool) if h.external else 0
    if gaps != expected:
        raise CaseFailed("gaps_not_counted", gaps=gaps, expected=expected)


async def testing_marked(h: ConformanceHarness, clock: _Clock) -> None:
    source = h.source(C.TESTING_MARKED.value)
    rows = _shippable(h, await _recorded(h, _items(source, clock.recent, 2, testing=True)))
    await h.backend.ship(rows)
    await h.mark_shipped(rows)
    held = await h.held([r.id for r in rows])
    missing = sum(1 for r in rows if r.id not in held)
    unmarked = sum(1 for c in held.values() if not c.testing)
    if missing or unmarked:
        raise CaseFailed("canary_not_marked", missing=missing, unmarked=unmarked)


async def egress_only_instance(h: ConformanceHarness, clock: _Clock) -> None:
    del clock
    calls = h.outbound()
    if not h.external:
        if calls:
            raise CaseFailed("builtin_called_out", calls=len(calls))
        return
    elsewhere = sum(1 for o in calls if o.host != h.instance_host)
    if elsewhere or h.instance_host is None:
        raise CaseFailed("egress_outside_instance", calls=elsewhere)


Case = Callable[[ConformanceHarness, _Clock], Coroutine[None, None, None]]

CASES: Final[dict[ConformanceCase, Case]] = {
    C.SHIP_IDEMPOTENT: ship_idempotent,
    C.READ_BACK_HASH: read_back_hash,
    C.CLASSIFICATION_CAP: classification_cap,
    C.FIELD_ALLOWLIST: field_allowlist,
    C.PURGE_EFFECTIVE: purge_effective,
    C.LINKED_NOT_SHIPPED_TWICE: linked_not_shipped_twice,
    C.OUTAGE_BOUNDED: outage_bounded,
    C.TESTING_MARKED: testing_marked,
    C.EGRESS_ONLY_INSTANCE: egress_only_instance,
}
"""Every case but ``no_values_in_logs``, which checks what the others logged."""


class _Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        """A malformed record keeps what can be kept: its unformatted message."""
        try:
            self.lines.append(record.getMessage())
        except (TypeError, ValueError):
            self.lines.append(str(record.msg))


def _message(error: BaseException) -> str:
    if isinstance(error, CaseFailed):
        return str(error)[:MAX_MESSAGE]
    return f"error:{type(error).__name__}"[:MAX_MESSAGE]


def _result(
    case: ConformanceCase, started: float, error: BaseException | None
) -> ConformanceCaseResult:
    return ConformanceCaseResult(
        case=case,
        passed=error is None,
        duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        message=None if error is None else _message(error),
    )


def _leaks(lines: Sequence[str]) -> int:
    return sum(1 for line in lines for m in MARKERS if m in line)


async def run_suite(
    h: ConformanceHarness,
    *,
    cases: Collection[ConformanceCase] | None = None,
    now: datetime | None = None,
) -> SuiteRun:
    """Run ``cases`` (default: all) against ``h``, in :data:`ORDER`. Every failure is a
    result, never a crash."""
    selected = set(cases) if cases is not None else set(ORDER)
    clock = _Clock(now if now is not None else datetime.now(UTC), h.retention_days)
    results: list[ConformanceCaseResult] = []
    handler = _Lines()
    root = logging.getLogger()
    previous_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    entries: list[MutableMapping[str, object]]
    try:
        with structlog.testing.capture_logs() as entries:
            for case in ORDER:
                if case not in selected or case is C.NO_VALUES_IN_LOGS:
                    continue
                started = time.monotonic()
                try:
                    await CASES[case](h, clock)
                except Exception as error:
                    results.append(_result(case, started, error))
                else:
                    results.append(_result(case, started, None))
    finally:
        root.removeHandler(handler)
        root.setLevel(previous_level)
    if C.NO_VALUES_IN_LOGS in selected:
        started = time.monotonic()
        lines = [repr(e) for e in entries] + handler.lines + [r.message or "" for r in results]
        leaked = _leaks(lines)
        results.append(
            _result(
                C.NO_VALUES_IN_LOGS,
                started,
                CaseFailed("values_in_logs", lines=leaked) if leaked else None,
            )
        )
    order = {c: i for i, c in enumerate(ConformanceCase)}
    return SuiteRun(tuple(sorted(results, key=lambda r: order[r.case])))
