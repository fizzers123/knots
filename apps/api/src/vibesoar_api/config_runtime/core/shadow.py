"""Shadow evaluation: the candidate in TEST decides every PROD decision next to PROD.

The candidate's answer is dropped. Only counts are kept: ``same``, ``newly_allowed`` and
``newly_denied``, in total and by role, action, ticket type and reason pair
(``ShadowBreakdown``). No user, ticket or value is kept, not even in memory: the recorder
sees the subject's roles and the resource's type, nothing else.

Comparison by outcome: ``deny`` < ``allow_masked`` < ``allow``. A candidate that grants
more is ``newly_allowed``, one that grants less is ``newly_denied``. A candidate that
raises is recorded with the reason ``error`` and counts as a denial (fail closed: a rule
that crashes must never mean "allow"); it never fails the request.

The role of a decision is the most privileged role the subject holds (the active policy's
``role_order``), so every decision is counted once and the breakdown never counts more
decisions than the totals. At most ``MAX_BREAKDOWN`` pairs are kept per evaluation; more
pairs are counted in the totals only.
"""

import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import IntEnum

from pydantic import JsonValue, ValidationError

from vibesoar_contracts.config import ShadowBreakdown, ShadowCounts
from vibesoar_contracts.enums import Role, TicketType
from vibesoar_policy.model import Decision, Reason

MAX_BREAKDOWN = 2000
"""``ShadowEvaluation.breakdown`` holds at most 2000 pairs."""
ERROR_REASON = "error"


class Change(IntEnum):
    SAME = 0
    NEWLY_ALLOWED = 1
    NEWLY_DENIED = 2


def _rank(decision: Decision) -> int:
    if not decision.allowed:
        return 0
    return 1 if decision.reason is Reason.ALLOWED_MASKED else 2


def change(prod: Decision, candidate: Decision | None) -> Change:
    """How the candidate's answer differs from PROD's; ``None`` (it raised) is a denial."""
    other = 0 if candidate is None else _rank(candidate)
    mine = _rank(prod)
    if other > mine:
        return Change.NEWLY_ALLOWED
    if other < mine:
        return Change.NEWLY_DENIED
    return Change.SAME


def primary_role(roles: Iterable[Role], role_order: Sequence[Role]) -> Role | None:
    """The most privileged role held (``role_order`` is least privileged first)."""
    held = set(roles)
    for role in reversed(role_order):
        if role in held:
            return role
    return min(held, key=lambda r: r.value) if held else None


@dataclass(frozen=True)
class ShadowKey:
    role: Role
    action: str
    ticket_type: TicketType | None
    prod_reason: str
    candidate_reason: str


@dataclass
class ShadowBatch:
    """Counts since the last flush."""

    counts: list[int] = field(default_factory=lambda: [0, 0, 0])
    breakdown: dict[ShadowKey, list[int]] = field(default_factory=dict)
    errors: int = 0
    overflow: int = 0

    @property
    def decisions(self) -> int:
        return sum(self.counts)

    def add(self, key: ShadowKey | None, what: Change, n: int = 1) -> None:
        self.counts[what] += n
        if key is not None:
            self._pair(key, what, n)

    def _pair(self, key: ShadowKey, what: Change, n: int) -> None:
        row = self.breakdown.get(key)
        if row is None:
            if len(self.breakdown) >= MAX_BREAKDOWN:
                self.overflow += n
                return
            row = self.breakdown[key] = [0, 0, 0]
        row[what] += n

    def merge(self, other: "ShadowBatch") -> None:
        for what in Change:
            self.counts[what] += other.counts[what]
        for key, row in other.breakdown.items():
            for what in Change:
                if row[what]:
                    self._pair(key, what, row[what])
        self.errors += other.errors
        self.overflow += other.overflow


class ShadowRecorder:
    """Thread-safe counters of one candidate in one process (sync routes run in threads)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._batch = ShadowBatch()

    def record(
        self,
        role: Role | None,
        action: str,
        ticket_type: TicketType | None,
        prod: Decision,
        candidate: Decision | None,
    ) -> None:
        what = change(prod, candidate)
        key = (
            None
            if role is None
            else ShadowKey(
                role,
                action,
                ticket_type,
                prod.reason.value,
                ERROR_REASON if candidate is None else candidate.reason.value,
            )
        )
        with self._lock:
            self._batch.add(key, what)
            if candidate is None:
                self._batch.errors += 1

    def drain(self) -> ShadowBatch:
        with self._lock:
            batch, self._batch = self._batch, ShadowBatch()
        return batch

    def restore(self, batch: ShadowBatch) -> None:
        """Put back counts a flush could not write (the database was down)."""
        with self._lock:
            batch.merge(self._batch)
            self._batch = batch

    def pending(self) -> int:
        with self._lock:
            return self._batch.decisions


def _key_of(entry: ShadowBreakdown) -> ShadowKey:
    return ShadowKey(
        entry.role, entry.action, entry.ticket_type, entry.prod_reason, entry.candidate_reason
    )


def merge_breakdown(existing: Sequence[object], batch: ShadowBatch) -> tuple[list[JsonValue], int]:
    """The stored breakdown plus ``batch``. Entries that do not parse are kept as they are
    (counts never go down); new pairs beyond ``MAX_BREAKDOWN`` are returned as overflow."""
    out: list[JsonValue] = []
    index: dict[ShadowKey, int] = {}
    parsed: list[ShadowBreakdown | None] = []
    for raw in existing:
        try:
            entry = ShadowBreakdown.model_validate(raw)
        except ValidationError:
            entry = None
        parsed.append(entry)
        if entry is not None:
            index.setdefault(_key_of(entry), len(parsed) - 1)
    overflow = 0
    added: dict[ShadowKey, list[int]] = {}
    for key, row in batch.breakdown.items():
        if key in index or len(parsed) + len(added) < MAX_BREAKDOWN:
            added[key] = row
        else:
            overflow += sum(row)
    for position, (raw, entry) in enumerate(zip(existing, parsed, strict=True)):
        if entry is None:
            out.append(_plain(raw))
            continue
        key = _key_of(entry)
        extra: list[int] | None = added.pop(key, None) if index.get(key) == position else None
        if extra is not None:
            entry = _with(entry, extra)
        out.append(_dump(entry))
    for key, row in added.items():
        out.append(
            _dump(
                ShadowBreakdown(
                    role=key.role,
                    action=key.action,
                    ticket_type=key.ticket_type,
                    prod_reason=key.prod_reason,
                    candidate_reason=key.candidate_reason,
                    counts=ShadowCounts(
                        same=row[Change.SAME],
                        newly_allowed=row[Change.NEWLY_ALLOWED],
                        newly_denied=row[Change.NEWLY_DENIED],
                    ),
                )
            )
        )
    return out, overflow


def _with(entry: ShadowBreakdown, row: list[int]) -> ShadowBreakdown:
    counts = entry.counts
    return entry.model_copy(
        update={
            "counts": ShadowCounts(
                same=counts.same + row[Change.SAME],
                newly_allowed=counts.newly_allowed + row[Change.NEWLY_ALLOWED],
                newly_denied=counts.newly_denied + row[Change.NEWLY_DENIED],
            )
        }
    )


def _dump(entry: ShadowBreakdown) -> JsonValue:
    value: JsonValue = entry.model_dump(mode="json")
    return value


def _plain(raw: object) -> JsonValue:
    """A stored entry that does not parse, kept unchanged (JSON from the database)."""
    if raw is None or isinstance(raw, str | int | float | bool):
        return raw
    if isinstance(raw, list):
        return [_plain(item) for item in raw]
    if isinstance(raw, dict):
        return {str(k): _plain(v) for k, v in raw.items()}
    return str(raw)
