"""The indicator book: the life of a CTI indicator across reads (ADR 0030 CT2, Q8).

Silver keeps every version a TAXII server served (``silver.cti_indicators``, one row per
``stixId`` and ``version``, from ``silver-taxii-cti``). The book reads those rows in
version order and decides, per indicator of one instance:

- **the key** is the id the instance serves (the one a sighting references, CT6). The
  producer's ids a platform kept (``originalIds``) are aliases: a row whose served id is a
  known alias, or that shares an original id with a known indicator, is that indicator
  (``merged_by_alias``), so a rewritten id keeps one indicator;
- **the newest version wins**, also an un-revoke (Q8: revoked follows the source); an
  older version that arrives later is ``stale`` and changes nothing;
- **a history row** is a version whose content differs from the last one's other than by
  its version (``modified``, the aliases); a version that differs only by them is
  ``unchanged`` and adds no history row (OpenCTI sets ``modified`` to its own update
  time);
- **the state** at a time: ``not_matchable`` (CT2), ``revoked`` (as served: OpenCTI serves
  an expired indicator as revoked), ``expired`` (past ``validUntil``), ``pending`` (before
  ``validFrom``) or ``active``. Only an ``active`` indicator matches, at once.

A **state change** (:class:`StateChange`) is a change between the state an indicator had
when KNOTS last recorded it and its state now: ``revoked``, ``unrevoked``, ``expired`` and
``renewed`` (an expired indicator whose source moved ``validUntil``). Each one is one
audit record and one activity entry (Q8, decided by the user 2026-11-16): the activity on
every open ticket that links the indicator's entity, the audit record alone when none
does. The book is pure: it never reads or writes a store, and it names ids, versions and
counts only.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Final

from vibesoar_contracts.silver import CtiIndicatorRecord

MAX_HISTORY: Final = 50
"""History rows kept per indicator, the newest; older ones stay in Silver."""
_VOLATILE: Final = frozenset({"version", "originalIds", "stixId"})
"""What a platform changes without changing the indicator (CT2)."""
_CONTEXT: Final = frozenset({"producerName", "relatedRefs"})
"""What Silver reads from the other objects of the same read (the producer's identity, the
relationships): a later read that does not serve them again leaves them empty, which is
not a change of the indicator. The book keeps the earlier values then."""


class IndicatorState(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    EXPIRED = "expired"
    PENDING = "pending"
    NOT_MATCHABLE = "not_matchable"


class ChangeKind(StrEnum):
    """A change of an indicator's state that KNOTS records (Q8)."""

    REVOKED = "revoked"
    UNREVOKED = "unrevoked"
    EXPIRED = "expired"
    RENEWED = "renewed"


class Outcome(StrEnum):
    """What one Silver row did to the book (counted per run, ``cti.ingested``)."""

    NEW = "new"
    CHANGED = "changed"
    UNCHANGED = "unchanged"
    STALE = "stale"
    MERGED_BY_ALIAS = "merged_by_alias"


def state_at(record: CtiIndicatorRecord, now: datetime) -> IndicatorState:
    """The state of one version at ``now``; only ``active`` matches (CT2)."""
    if not record.matchable:
        return IndicatorState.NOT_MATCHABLE
    if record.revoked:
        return IndicatorState.REVOKED
    if record.valid_until is not None and now >= record.valid_until:
        return IndicatorState.EXPIRED
    if now < record.valid_from:
        return IndicatorState.PENDING
    return IndicatorState.ACTIVE


def change_between(before: IndicatorState, after: IndicatorState) -> ChangeKind | None:
    """The recorded change from ``before`` to ``after``, or ``None`` (a new indicator, a
    pending one that starts, or no change). Revoked wins over expired: a server that
    serves an expired indicator as revoked records ``revoked``."""
    if before == after:
        return None
    if after is IndicatorState.REVOKED:
        return ChangeKind.REVOKED
    if before is IndicatorState.REVOKED:
        return ChangeKind.UNREVOKED
    if after is IndicatorState.EXPIRED:
        return ChangeKind.EXPIRED
    if before is IndicatorState.EXPIRED:
        return ChangeKind.RENEWED
    return None


def _with_context(record: CtiIndicatorRecord, earlier: CtiIndicatorRecord) -> CtiIndicatorRecord:
    """``record`` with the earlier version's read context where its own read had none."""
    update: dict[str, object] = {}
    if record.producer_name is None and record.producer_id == earlier.producer_id:
        update["producer_name"] = earlier.producer_name
    if not record.related_refs:
        update["related_refs"] = list(earlier.related_refs)
    return record.model_copy(update=update) if update else record


def content_hash(record: CtiIndicatorRecord) -> str:
    """SHA-256 of the row without what a platform changes on its own (CT2)."""
    data = {
        k: v
        for k, v in record.model_dump(mode="json", by_alias=True).items()
        if k not in _VOLATILE | _CONTEXT
    }
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class Indicator:
    """One indicator of one instance: its newest version and its history rows."""

    key: str
    current: CtiIndicatorRecord
    aliases: set[str] = field(default_factory=set)
    history: list[datetime] = field(default_factory=list)
    digest: str = ""

    def state(self, now: datetime) -> IndicatorState:
        return state_at(self.current, now)

    @property
    def entity_ids(self) -> list[str]:
        return sorted({v.entity_id for v in self.current.values})


@dataclass(frozen=True)
class StateChange:
    """One change of an indicator's state: ids and states, never a value."""

    instance_id: str
    stix_id: str
    version: datetime
    kind: ChangeKind
    before: IndicatorState
    after: IndicatorState
    entity_ids: tuple[str, ...]


class IndicatorBook:
    """The indicators of one instance, built from its Silver rows in version order."""

    def __init__(self, instance_id: str) -> None:
        self.instance_id = instance_id
        self._indicators: dict[str, Indicator] = {}
        self._alias_of: dict[str, str] = {}
        self.counts: Counter[Outcome] = Counter()

    @classmethod
    def build(cls, instance_id: str, records: Iterable[CtiIndicatorRecord]) -> "IndicatorBook":
        """The book of ``instance_id`` from its rows (any order; other instances ignored)."""
        book = cls(instance_id)
        mine = [r for r in records if r.instance_id == instance_id]
        for record in sorted(mine, key=lambda r: (r.version, r.stix_id)):
            book.apply(record)
        return book

    def __len__(self) -> int:
        return len(self._indicators)

    def _key_of(self, record: CtiIndicatorRecord) -> tuple[str, bool]:
        if record.stix_id in self._indicators:
            return record.stix_id, False
        for candidate in (record.stix_id, *record.original_ids):
            found = candidate if candidate in self._indicators else self._alias_of.get(candidate)
            if found is not None:
                return found, True
        return record.stix_id, False

    def apply(self, record: CtiIndicatorRecord) -> Outcome:
        """One Silver row; the outcome is also counted."""
        key, merged = self._key_of(record)
        outcome = self._apply(key, record)
        if merged:
            outcome = Outcome.MERGED_BY_ALIAS
        self.counts[outcome] += 1
        return outcome

    def _apply(self, key: str, record: CtiIndicatorRecord) -> Outcome:
        aliases = {*record.original_ids, record.stix_id} - {key}
        digest = content_hash(record)
        known = self._indicators.get(key)
        if known is None:
            entry = Indicator(key, record, aliases, [record.version], digest)
            self._indicators[key] = entry
            self._alias(key, aliases)
            return Outcome.NEW
        self._alias(key, aliases)
        known.aliases |= aliases
        if record.version <= known.current.version:
            return Outcome.STALE if record.version < known.current.version else Outcome.UNCHANGED
        if digest == known.digest:
            return Outcome.UNCHANGED
        known.current = _with_context(record, known.current)
        known.digest = digest
        known.history = [*known.history, record.version][-MAX_HISTORY:]
        return Outcome.CHANGED

    def _alias(self, key: str, aliases: Iterable[str]) -> None:
        for alias in aliases:
            self._alias_of.setdefault(alias, key)

    def get(self, stix_id: str) -> Indicator | None:
        """The indicator served as ``stix_id`` or known by it as an alias."""
        key = stix_id if stix_id in self._indicators else self._alias_of.get(stix_id)
        return None if key is None else self._indicators.get(key)

    def indicators(self) -> list[Indicator]:
        return [self._indicators[k] for k in sorted(self._indicators)]

    def active(self, now: datetime) -> list[Indicator]:
        """The indicators that match at ``now``."""
        return [i for i in self.indicators() if i.state(now) is IndicatorState.ACTIVE]

    def by_entity(self) -> dict[str, list[Indicator]]:
        """Every entity a matchable indicator names, with those indicators (any state)."""
        found: dict[str, list[Indicator]] = {}
        for indicator in self.indicators():
            for entity_id in indicator.entity_ids:
                found.setdefault(entity_id, []).append(indicator)
        return found

    def changes(self, recorded: Mapping[str, IndicatorState], now: datetime) -> list[StateChange]:
        """The state changes since KNOTS recorded ``recorded`` (stix id to state; an
        indicator KNOTS never recorded has no change, its first state is not one)."""
        found: list[StateChange] = []
        for indicator in self.indicators():
            before = recorded.get(indicator.key)
            if before is None:
                continue
            after = indicator.state(now)
            kind = change_between(before, after)
            if kind is not None:
                found.append(
                    StateChange(
                        instance_id=self.instance_id,
                        stix_id=indicator.key,
                        version=indicator.current.version,
                        kind=kind,
                        before=before,
                        after=after,
                        entity_ids=tuple(indicator.entity_ids),
                    )
                )
        return found


def outcome_counts(books: Sequence[IndicatorBook]) -> dict[str, int]:
    """The outcomes of every book, by name, for ``cti.ingested``."""
    total: Counter[Outcome] = Counter()
    for book in books:
        total.update(book.counts)
    return {o.value: total[o] for o in Outcome if total[o]}
