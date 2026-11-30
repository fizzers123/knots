"""The counts of one CTI read (ADR 0030 CT9): ``cti.ingested``.

One record per instance, collection and read, never per object: objects read, accepted
(a Silver row), refused per reason (``tlp_red_refused``, ``schema``, ``not_read``, a seal's
``oversize``, ...), used as context only, and what the indicator book made of the accepted
rows (``new``, ``changed``, ``unchanged``, ``stale``, ``merged_by_alias``). Counts and codes
only, never a value: the worker writes it as the read's one audit record, the row the CTI
sources page reads and Prometheus counters (``vibesoar_worker.cti_reads``, AN-050).

**A read that fails part-way** (AN-050) carries its code in ``failed`` and what it counted
before: its accepted, context and refused objects may add up to less than ``read``. A read
that ran through accounts for every object it read. A reason that is not a code becomes
``other``; past :data:`MAX_REASONS` reasons the rest are ``other`` too, so a record never
carries a server's text and never grows without bound.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Final, Self

from pydantic import Field, model_validator

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.cti import READ_FAILURE_PATTERN, TaxiiCollectionId
from vibesoar_contracts.ids import Slug

EVENT: Final = "cti.ingested"
REASON_PATTERN: Final = r"^[a-z][a-z0-9_]{0,63}$"
OTHER: Final = "other"
"""The reason of a refusal whose code is not one (or one past :data:`MAX_REASONS`)."""
UNACCOUNTED: Final = "unaccounted"
"""The reason of an object a read that ran through neither accepted, used nor refused."""
MAX_REASONS: Final = 32
_REASON: Final = re.compile(REASON_PATTERN)


def reason_counts(reasons: Mapping[str, int]) -> dict[str, int]:
    """``reasons`` as codes only, sorted: a reason that is not a code, and every reason
    past the first ``MAX_REASONS - 1`` codes, is counted as :data:`OTHER`. Zero counts are
    left out."""
    found: Counter[str] = Counter()
    for reason, count in reasons.items():
        if count:
            found[reason if _REASON.fullmatch(reason) else OTHER] += count
    ordered = sorted(found.items())
    if len(ordered) <= MAX_REASONS:
        return dict(ordered)
    kept = [(k, v) for k, v in ordered if k != OTHER][: MAX_REASONS - 1]
    rest = sum(found.values()) - sum(v for _, v in kept)
    return dict(sorted([*kept, (OTHER, rest)]))


class IngestCounts(ContractModel):
    """``cti.ingested``: one read of one collection of one instance."""

    instance_id: Slug
    collection_id: TaxiiCollectionId
    read: int = Field(ge=0)
    accepted: int = Field(ge=0)
    context: int = Field(default=0, ge=0)
    refused: dict[str, int] = Field(default_factory=dict, max_length=MAX_REASONS)
    outcomes: dict[str, int] = Field(default_factory=dict, max_length=8)
    failed: str | None = Field(default=None, pattern=READ_FAILURE_PATTERN)
    """Why the read failed part-way, a code; ``None`` for a read that ran through."""

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        if any(n < 0 for n in (*self.refused.values(), *self.outcomes.values())):
            msg = "counts are not negative"
            raise ValueError(msg)
        if any(_REASON.fullmatch(k) is None for k in (*self.refused, *self.outcomes)):
            msg = "reasons and outcomes are codes"
            raise ValueError(msg)
        counted = self.accepted + self.context + sum(self.refused.values())
        if self.failed is None and counted != self.read:
            msg = "every object read is accepted, context or refused"
            raise ValueError(msg)
        if counted > self.read:
            msg = "a read counts no more objects than it read"
            raise ValueError(msg)
        return self

    @property
    def counted(self) -> int:
        """The objects accounted for: all of them for a read that ran through."""
        return self.accepted + self.context + sum(self.refused.values())

    @classmethod
    def of(
        cls,
        instance_id: str,
        collection_id: str,
        *,
        accepted: int,
        skipped: Iterable[str | None],
        outcomes: Mapping[str, int] | None = None,
    ) -> Self:
        """From a Silver run: ``skipped`` holds one reason per skipped item (``None`` for
        an item used as context)."""
        reasons = Counter(skipped)
        context = reasons.pop(None, 0)
        refused = reason_counts({str(k): v for k, v in reasons.items()})
        return cls(
            instance_id=instance_id,
            collection_id=collection_id,
            read=accepted + context + sum(refused.values()),
            accepted=accepted,
            context=context,
            refused=refused,
            outcomes=dict(outcomes or {}),
        )

    @classmethod
    def of_read(
        cls,
        instance_id: str,
        collection_id: str,
        *,
        read: int,
        accepted: int = 0,
        context: int = 0,
        refused: Mapping[str, int] | None = None,
        failed: str | None = None,
    ) -> Self:
        """One read of ``read`` objects (AN-050). A read that ran through (``failed`` is
        ``None``) accounts for every object: one not accepted, context or refused is
        refused as :data:`UNACCOUNTED`. A read that failed keeps what it counted; when it
        counted more than ``read`` (a notebook that emitted twice for an item), ``read`` is
        what it counted."""
        reasons = reason_counts(dict(refused or {}))
        counted = accepted + context + sum(reasons.values())
        if failed is None and counted < read:
            missing = reasons.get(UNACCOUNTED, 0) + read - counted
            reasons = reason_counts({**reasons, UNACCOUNTED: missing})
        return cls(
            instance_id=instance_id,
            collection_id=collection_id,
            read=max(read, counted),
            accepted=accepted,
            context=context,
            refused=reasons,
            failed=failed,
        )


__all__ = [
    "EVENT",
    "MAX_REASONS",
    "OTHER",
    "REASON_PATTERN",
    "UNACCOUNTED",
    "IngestCounts",
    "reason_counts",
]
