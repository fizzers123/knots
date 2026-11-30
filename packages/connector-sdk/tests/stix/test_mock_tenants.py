"""``taxii-cti`` against the mock world's two TAXII 2.1 servers, in process (AN-032):
the definition reads, the Silver notebook refines, the indicator book decides.

The acceptance of AN-032 against the mock (ADR 0030 CT2, CT4, Q8):

- the standard server, which does not filter TLP:RED: RED is refused at Silver and counted;
- the OpenCTI-like server: rewritten ids keep one indicator, a version that differs only by
  ``modified`` adds no history row, an expired indicator served ``revoked: true`` stops
  matching, and an un-revoked indicator matches again (revoked follows the source).
"""

import copy
from datetime import timedelta
from pathlib import Path

from vibesoar_connector_sdk.stix import (
    ChangeKind,
    IndicatorBook,
    IndicatorState,
    Outcome,
    attribute_name,
    cti_attribute,
    entity_classification,
)
from vibesoar_connectors_mock import demo, taxii
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.silver import CtiIndicatorRecord, NotMatchableReason, Tlp

from .taxii_world import START, World, silver

C2 = "ip:203.0.113.47"


def by_name(records: list[CtiIndicatorRecord]) -> dict[str, CtiIndicatorRecord]:
    return {str(r.name): r for r in records}


async def test_the_standard_server_through_the_definition(tmp_path: Path) -> None:
    world = World(tmp_path)
    events = await world.read()
    refined = silver(events)
    names = by_name(refined.indicators)
    assert len(names) == 9
    c2 = names[f"C2 {demo.C2_IP}"]
    assert [v.entity_id for v in c2.values] == [C2]
    assert (c2.tlp, c2.classification, c2.confidence) == (
        Tlp.AMBER,
        Classification.CONFIDENTIAL,
        85,
    )
    assert c2.producer_name == "Example National CERT (fictional)"
    assert c2.related_refs == [taxii.MALWARE_ID]
    assert names[demo.PHISH_DOMAIN].classification is Classification.INTERNAL
    strict = names["AMBER+STRICT 203.0.113.99"]
    assert (strict.tlp, strict.classification) == (Tlp.AMBER_STRICT, Classification.CONFIDENTIAL)
    assert names["Sigma: 7-Zip spawning PowerShell"].not_matchable_reason is (
        NotMatchableReason.PATTERN_TYPE_NOT_STIX
    )
    assert names[f"Invoice ZIP {demo.ZIP_NAME}"].not_matchable_reason is (
        NotMatchableReason.OPERATOR_NOT_SUPPORTED
    )
    (report,) = refined.reports
    assert report.cve_ids == ["CVE-2025-0411"]
    assert report.advisories is True
    every = {r.stix_id for r in refined.indicators}
    assert taxii.INDICATOR_IDS["c2-ip"] in every
    assert all(r.instance_id == "cti-mock" for r in refined.indicators)


async def test_red_is_refused_and_counted_even_when_the_server_did_not_filter_it(
    tmp_path: Path,
) -> None:
    """The standard server serves TLP:RED; the refinement refuses it."""
    world = World(tmp_path)
    events = await world.read()
    red = taxii.INDICATOR_IDS["red-ip"]
    assert red in {e.id for e in events}
    refined = silver(events)
    assert red not in {r.stix_id for r in refined.indicators}
    assert list(refined.result.rejected.values()).count("tlp_red_refused") == 1
    assert "203.0.113.23" not in str([r.model_dump() for r in refined.indicators])


async def test_opencti_hides_red_and_rewrites_ids_that_keep_one_indicator(
    tmp_path: Path,
) -> None:
    """A later read of the same platform keeps the served id as the key."""
    world = World(tmp_path)
    events = await world.read("opencti")
    assert taxii.opencti_id(taxii.INDICATOR_IDS["red-ip"]) not in {e.id for e in events}
    refined = silver(events, "opencti")
    c2 = by_name(refined.indicators)[f"C2 {demo.C2_IP}"]
    original = taxii.INDICATOR_IDS["c2-ip"]
    assert c2.stix_id == taxii.opencti_id(original)
    assert c2.original_ids == [original]
    assert c2.related_refs == [taxii.opencti_id(taxii.MALWARE_ID)]
    book = IndicatorBook.build("cti-opencti", refined.indicators)
    assert book.get(original) is book.get(c2.stix_id)
    world.now = START + timedelta(hours=2)
    again = silver(await world.read("opencti", since=START), "opencti")
    book = IndicatorBook.build("cti-opencti", [*refined.indicators, *again.indicators])
    keys = [i.key for i in book.indicators()]
    assert len(keys) == len(set(keys)) == len(refined.indicators)


async def test_a_platform_that_rekeys_keeps_one_indicator_by_alias(tmp_path: Path) -> None:
    world = World(tmp_path)
    served = by_name(silver(await world.read("opencti"), "opencti").indicators)
    rewritten = served[f"C2 {demo.C2_IP}"]
    as_produced = rewritten.model_copy(
        update={"stix_id": rewritten.original_ids[0], "original_ids": []}
    )
    book = IndicatorBook.build("cti-opencti", [as_produced, rewritten])
    assert len(book) == 1
    assert book.counts[Outcome.MERGED_BY_ALIAS] == 1
    assert book.get(rewritten.stix_id) is book.get(as_produced.stix_id)


async def test_a_modified_only_version_adds_no_history_row(tmp_path: Path) -> None:
    """The platform touches the indicator again: a new ``modified``, nothing else."""
    world = World(tmp_path)
    first = silver(await world.read("opencti"), "opencti").indicators
    server = world.service.server("prod", "opencti")
    producer = next(o for o in taxii.producer_content() if o["id"] == taxii.INDICATOR_IDS["c2-ip"])
    later = START + timedelta(minutes=30)
    server.pending.append((later, copy.deepcopy(producer)))
    world.now = later + timedelta(minutes=1)
    second = silver(await world.read("opencti", since=START), "opencti").indicators
    touched = by_name(second)[f"C2 {demo.C2_IP}"]
    before = by_name(first)[f"C2 {demo.C2_IP}"]
    assert touched.version > before.version
    book = IndicatorBook.build("cti-opencti", [*first, *second])
    indicator = book.get(touched.stix_id)
    assert indicator is not None
    assert indicator.history == [before.version]
    assert indicator.current.version == before.version
    assert book.counts[Outcome.UNCHANGED] >= 1


async def test_an_expired_indicator_served_revoked_stops_matching(tmp_path: Path) -> None:
    """OpenCTI serves an expired indicator as revoked."""
    world = World(tmp_path)
    refined = silver(await world.read("opencti"), "opencti")
    expired = by_name(refined.indicators)["Expired 203.0.113.10"]
    assert expired.revoked is True
    book = IndicatorBook.build("cti-opencti", refined.indicators)
    indicator = book.get(expired.stix_id)
    assert indicator is not None
    assert indicator.state(world.now) is IndicatorState.REVOKED
    assert indicator not in book.active(world.now)
    assert "ip:203.0.113.10" not in {e for i in book.active(world.now) for e in i.entity_ids}


async def test_revoked_follows_the_source_and_each_change_is_one_record(tmp_path: Path) -> None:
    """When the platform's analyst un-revokes it an hour later, the newest version wins (Q8)."""
    world = World(tmp_path)
    first = silver(await world.read("opencti"), "opencti").indicators
    book = IndicatorBook.build("cti-opencti", first)
    revoked = next(i for i in book.indicators() if i.current.name == "Revoked 203.0.113.66")
    assert revoked.state(world.now) is IndicatorState.REVOKED
    recorded = {i.key: i.state(world.now) for i in book.indicators()}
    assert book.changes(recorded, world.now) == []
    world.now = START + timedelta(hours=2)
    second = silver(await world.read("opencti", since=START), "opencti").indicators
    book = IndicatorBook.build("cti-opencti", [*first, *second])
    again = book.get(revoked.key)
    assert again is not None
    assert again.state(world.now) is IndicatorState.ACTIVE
    assert again in book.active(world.now)
    (change,) = book.changes(recorded, world.now)
    assert (change.kind, change.stix_id, change.entity_ids) == (
        ChangeKind.UNREVOKED,
        revoked.key,
        ("ip:203.0.113.66",),
    )


async def test_the_entity_attribute_of_the_c2_address(tmp_path: Path) -> None:
    world = World(tmp_path)
    book = IndicatorBook.build("cti-mock", silver(await world.read()).indicators)
    indicators = book.by_entity()[C2]
    attribute = cti_attribute(indicators, world.now)
    assert attribute_name("cti-mock") == "cti.cti-mock"
    assert attribute["active"] is True
    listed = attribute["indicators"]
    assert isinstance(listed, list)
    (entry,) = listed
    assert isinstance(entry, dict)
    assert entry["stixId"] == taxii.INDICATOR_IDS["c2-ip"]
    assert entry["confidence"] == 85
    assert entry["tlp"] == "amber"
    assert entity_classification(indicators) is Classification.CONFIDENTIAL
    assert entity_classification(indicators, Classification.CID) is Classification.CID
