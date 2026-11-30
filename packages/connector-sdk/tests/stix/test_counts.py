"""``cti.ingested`` (AN-032, ADR 0030 CT9): one record per instance, collection and run,
counts and codes only, every object read accounted for; a read that failed part-way
(AN-050) carries its code and what it counted before."""

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk.stix import IngestCounts
from vibesoar_connector_sdk.stix.counts import (
    EVENT,
    MAX_REASONS,
    OTHER,
    UNACCOUNTED,
    reason_counts,
)

COLLECTION = "ebc76be2-9180-5b2d-810d-269de39a3b17"


def test_a_runs_counts_from_its_silver_outcomes() -> None:
    counts = IngestCounts.of(
        "cti-mock",
        COLLECTION,
        accepted=10,
        skipped=[None] * 8 + ["tlp_red_refused", "schema", "not_read"],
        outcomes={"new": 9, "unchanged": 1},
    )
    assert EVENT == "cti.ingested"
    assert (counts.read, counts.accepted, counts.context) == (21, 10, 8)
    assert counts.refused == {"not_read": 1, "schema": 1, "tlp_red_refused": 1}
    assert counts.model_dump(by_alias=True)["collectionId"] == COLLECTION


def test_counts_add_up() -> None:
    with pytest.raises(ValidationError):
        IngestCounts(instance_id="cti-mock", collection_id=COLLECTION, read=3, accepted=1)
    with pytest.raises(ValidationError):
        IngestCounts(
            instance_id="cti-mock",
            collection_id=COLLECTION,
            read=1,
            accepted=2,
            refused={"schema": -1},
        )


def test_a_read_that_failed_part_way_keeps_what_it_counted() -> None:
    """A read that ran through accounts for every object.

    A failure marker is a code, never a server's text. Never more counted than read."""
    counts = IngestCounts.of_read(
        "cti-mock",
        COLLECTION,
        read=20,
        accepted=6,
        context=2,
        refused={"schema": 1},
        failed="silver_failed",
    )
    assert (counts.read, counts.counted, counts.failed) == (20, 9, "silver_failed")
    with pytest.raises(ValidationError):
        IngestCounts(instance_id="cti-mock", collection_id=COLLECTION, read=20, accepted=6)
    with pytest.raises(ValidationError):
        IngestCounts(
            instance_id="cti-mock", collection_id=COLLECTION, read=0, accepted=0, failed="No!"
        )
    with pytest.raises(ValidationError):
        IngestCounts(
            instance_id="cti-mock", collection_id=COLLECTION, read=1, accepted=2, failed="x"
        )


def test_a_read_that_ran_through_accounts_for_every_object() -> None:
    counts = IngestCounts.of_read("cti-mock", COLLECTION, read=5, accepted=2, context=1)
    assert counts.refused == {UNACCOUNTED: 2}
    assert counts.counted == counts.read == 5
    more = IngestCounts.of_read("cti-mock", COLLECTION, read=1, accepted=2, failed="x")
    assert more.read == 2


def test_reasons_are_codes_and_bounded() -> None:
    assert reason_counts({"schema": 2, "Not A Code": 1, "": 1, "not_read": 0}) == {
        OTHER: 2,
        "schema": 2,
    }
    many = reason_counts({f"reason_{n:02d}": 1 for n in range(40)})
    assert len(many) == MAX_REASONS
    assert many[OTHER] == 40 - (MAX_REASONS - 1)
    assert sum(many.values()) == 40
    counts = IngestCounts.of("cti-mock", COLLECTION, accepted=0, skipped=["Server: said no"])
    assert counts.refused == {OTHER: 1}
