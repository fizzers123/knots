"""The indicator book (AN-032, ADR 0030 CT2 and Q8): states, the newest version wins,
history rows, aliases, and the state changes that each make one audit record and one
activity entry. Synthetic rows only."""

from datetime import UTC, datetime, timedelta
from typing import Final

import pytest

from vibesoar_connector_sdk.stix import (
    ChangeKind,
    IndicatorBook,
    IndicatorState,
    Outcome,
    change_between,
    content_hash,
    state_at,
)
from vibesoar_connector_sdk.stix.book import MAX_HISTORY, outcome_counts
from vibesoar_contracts.silver import CtiIndicatorRecord

T0: Final = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
NOW: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
SERVED: Final = "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a"
ORIGINAL: Final = "indicator--0b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d"
OTHER: Final = "indicator--1b6f1c2d-3e4f-5a6b-8c7d-9e0f1a2b3c4d"


def row(version: datetime = T0, **changes: object) -> CtiIndicatorRecord:
    data: dict[str, object] = {
        "sourceId": "taxii-cti",
        "instanceId": "cti-mock",
        "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
        "stixId": SERVED,
        "version": version.isoformat(),
        "pattern": "[ipv4-addr:value = '203.0.113.47']",
        "patternType": "stix",
        "matchable": True,
        "values": [{"kind": "ipv4-addr", "value": "203.0.113.47", "entityId": "ip:203.0.113.47"}],
        "tlp": "amber",
        "classification": "confidential",
        "confidence": 85,
        "validFrom": T0.isoformat(),
        "producerId": "identity--2f69fe09-5158-5275-8f19-417b650c9008",
        "producerName": "Example National CERT (fictional)",
    }
    record = CtiIndicatorRecord.model_validate(data)
    return record.model_copy(update=changes) if changes else record


@pytest.mark.parametrize(
    ("changes", "now", "state"),
    [
        ({}, NOW, IndicatorState.ACTIVE),
        ({"revoked": True}, NOW, IndicatorState.REVOKED),
        ({"valid_until": NOW}, NOW, IndicatorState.EXPIRED),
        ({"valid_until": NOW + timedelta(days=1)}, NOW, IndicatorState.ACTIVE),
        ({}, T0 - timedelta(seconds=1), IndicatorState.PENDING),
        (
            {"matchable": False, "not_matchable_reason": "operator_not_supported", "values": []},
            NOW,
            IndicatorState.NOT_MATCHABLE,
        ),
    ],
)
def test_the_state_of_a_version(
    changes: dict[str, object], now: datetime, state: IndicatorState
) -> None:
    assert state_at(row().model_copy(update=changes), now) is state


@pytest.mark.parametrize(
    ("before", "after", "kind"),
    [
        (IndicatorState.ACTIVE, IndicatorState.REVOKED, ChangeKind.REVOKED),
        (IndicatorState.EXPIRED, IndicatorState.REVOKED, ChangeKind.REVOKED),
        (IndicatorState.REVOKED, IndicatorState.ACTIVE, ChangeKind.UNREVOKED),
        (IndicatorState.REVOKED, IndicatorState.EXPIRED, ChangeKind.UNREVOKED),
        (IndicatorState.ACTIVE, IndicatorState.EXPIRED, ChangeKind.EXPIRED),
        (IndicatorState.EXPIRED, IndicatorState.ACTIVE, ChangeKind.RENEWED),
        (IndicatorState.PENDING, IndicatorState.ACTIVE, None),
        (IndicatorState.ACTIVE, IndicatorState.ACTIVE, None),
        (IndicatorState.ACTIVE, IndicatorState.NOT_MATCHABLE, None),
    ],
)
def test_which_changes_are_recorded(
    before: IndicatorState, after: IndicatorState, kind: ChangeKind | None
) -> None:
    assert change_between(before, after) is kind


def test_the_newest_version_wins_also_an_unrevoke() -> None:
    book = IndicatorBook.build(
        "cti-mock",
        [
            row(T0 + timedelta(hours=2), revoked=False),
            row(T0),
            row(T0 + timedelta(hours=1), revoked=True),
        ],
    )
    (indicator,) = book.indicators()
    assert indicator.current.revoked is False
    assert indicator.history == [T0, T0 + timedelta(hours=1), T0 + timedelta(hours=2)]
    assert indicator.state(NOW) is IndicatorState.ACTIVE
    assert book.active(NOW) == [indicator]


def test_an_older_version_arriving_later_is_stale() -> None:
    book = IndicatorBook("cti-mock")
    assert book.apply(row(T0 + timedelta(hours=1), revoked=True)) is Outcome.NEW
    assert book.apply(row(T0)) is Outcome.STALE
    assert book.apply(row(T0 + timedelta(hours=1), revoked=True)) is Outcome.UNCHANGED
    assert book.get(SERVED) is not None
    indicator = book.get(SERVED)
    assert indicator is not None
    assert indicator.current.revoked is True
    assert outcome_counts([book]) == {"new": 1, "unchanged": 1, "stale": 1}


def test_a_version_that_differs_only_by_modified_adds_no_history_row() -> None:
    book = IndicatorBook("cti-mock")
    book.apply(row(T0))
    touched = row(T0 + timedelta(days=1), producer_name=None, related_refs=[])
    assert content_hash(touched) == content_hash(row(T0))
    assert book.apply(touched) is Outcome.UNCHANGED
    indicator = book.get(SERVED)
    assert indicator is not None
    assert indicator.history == [T0]
    assert indicator.current.version == T0


def test_a_change_keeps_the_earlier_reads_context() -> None:
    """A new producer is not given the old producer's name."""
    book = IndicatorBook("cti-mock")
    book.apply(row(T0, related_refs=["malware--68c1f263-3e06-5a02-9fab-e96ae6ef675a"]))
    changed = row(T0 + timedelta(days=1), confidence=60, producer_name=None, related_refs=[])
    assert book.apply(changed) is Outcome.CHANGED
    indicator = book.get(SERVED)
    assert indicator is not None
    assert indicator.current.confidence == 60
    assert indicator.current.producer_name == "Example National CERT (fictional)"
    assert indicator.current.related_refs == ["malware--68c1f263-3e06-5a02-9fab-e96ae6ef675a"]
    moved = row(
        T0 + timedelta(days=2),
        producer_id="identity--e8523bf0-914a-5d7f-a9a4-c4c01afcd151",
        producer_name=None,
        related_refs=["malware--78c1f263-3e06-5a02-9fab-e96ae6ef675a"],
    )
    assert book.apply(moved) is Outcome.CHANGED
    latest = indicator.current
    assert latest.producer_name is None
    assert latest.related_refs == ["malware--78c1f263-3e06-5a02-9fab-e96ae6ef675a"]


def test_the_history_is_bounded() -> None:
    book = IndicatorBook("cti-mock")
    for n in range(MAX_HISTORY + 5):
        book.apply(row(T0 + timedelta(hours=n), confidence=n % 100))
    indicator = book.get(SERVED)
    assert indicator is not None
    assert len(indicator.history) == MAX_HISTORY
    assert indicator.history[-1] == T0 + timedelta(hours=MAX_HISTORY + 4)


def test_aliases_keep_one_indicator_whichever_id_comes_first() -> None:
    """Two served ids that share the producer's id are one indicator too."""
    produced = row(stix_id=ORIGINAL)
    rewritten = row(T0 + timedelta(hours=1), original_ids=[ORIGINAL], confidence=90)
    for order in ([produced, rewritten], [rewritten, produced]):
        book = IndicatorBook("cti-mock")
        for record in order:
            book.apply(record)
        assert len(book) == 1
        assert book.get(ORIGINAL) is book.get(SERVED)
        assert book.counts[Outcome.MERGED_BY_ALIAS] == 1
    book = IndicatorBook.build(
        "cti-mock",
        [rewritten, row(T0 + timedelta(hours=2), stix_id=OTHER, original_ids=[ORIGINAL])],
    )
    assert len(book) == 1
    assert book.get(OTHER) is book.get(SERVED)


def test_a_book_is_one_instances() -> None:
    book = IndicatorBook.build("cti-mock", [row(), row(instance_id="cti-opencti", stix_id=OTHER)])
    assert [i.key for i in book.indicators()] == [SERVED]
    assert book.get("indicator--ffffffff-3e4f-5a6b-8c7d-9e0f1a2b3c4d") is None


def test_state_changes_since_they_were_recorded() -> None:
    """An indicator KNOTS never recorded has no change: its first state is not one."""
    book = IndicatorBook.build(
        "cti-mock",
        [
            row(T0 + timedelta(hours=1), revoked=True),
            row(stix_id=OTHER, valid_until=NOW - timedelta(hours=1)),
            row(stix_id=ORIGINAL),
        ],
    )
    recorded = {
        SERVED: IndicatorState.ACTIVE,
        OTHER: IndicatorState.ACTIVE,
        ORIGINAL: IndicatorState.ACTIVE,
    }
    changes = {c.stix_id: c for c in book.changes(recorded, NOW)}
    assert set(changes) == {SERVED, OTHER}
    assert changes[SERVED].kind is ChangeKind.REVOKED
    assert changes[OTHER].kind is ChangeKind.EXPIRED
    assert changes[OTHER].entity_ids == ("ip:203.0.113.47",)
    assert changes[SERVED].instance_id == "cti-mock"
    assert book.changes({}, NOW) == []
    assert set(book.by_entity()) == {"ip:203.0.113.47"}
