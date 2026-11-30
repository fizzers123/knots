"""AN-034: the sighting's pure parts: ids, TLP, shape and the leak check."""

from datetime import UTC, datetime
from typing import Final

import pytest

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import TLP_2_IDS, Tlp
from vibesoar_worker.cti_publish.incident import quoted_ids
from vibesoar_worker.cti_publish.sighting import (
    CtiInstance,
    EntityFacts,
    Evidence,
    build_objects,
    envelope_sha256,
    instance_from_attributes,
    internal_values,
    leaks,
    run_key,
    shape_problem,
    sighting_id,
    sighting_of_key,
    sighting_tlp,
)

IDENTITY: Final = "identity--1b3d5f70-9a2c-5e4b-8d6f-0a1c3e5b7d90"
INDICATOR: Final = "indicator--4c1f9a2e-7b3d-5e60-8a1c-2d4e6f8a0b13"
ATTRIBUTES: Final = {
    "instanceId": "cti-test",
    "publishCollections": "f2f265ab-38aa-5470-bad4-875f14209a37",
    "readCollections": "ebc76be2-9180-5b2d-810d-269de39a3b17",
    "identityId": IDENTITY,
    "identityName": "Example Privatbank AG",
    "identityCreated": "2026-10-28T06:00:00.000Z",
}
CREATED: Final = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)
ZONES: Final = (
    EntityFacts("zone:office", "zone", "Office", {"network": "192.0.2.0/24"}),
    EntityFacts("zone:internet", "zone", "Internet", {"network": "0.0.0.0/0"}),
)
ENTITIES: Final = (
    EntityFacts(
        "device:laptop-zh-0412",
        "device",
        "LAPTOP-ZH-0412",
        {"fqdn": "laptop-zh-0412.corp.example-privatbank.example", "os": "Windows 11"},
    ),
    EntityFacts(
        "user:jmeier",
        "user",
        "Jana Meier",
        {"userPrincipalName": "jmeier@example-privatbank.example", "office": "Zurich"},
    ),
    EntityFacts("mail:7f3c2a91", "mail", "Outstanding invoice", {"networkMessageId": "7f3c2a91"}),
    EntityFacts("ip:192.0.2.45", "ip", "192.0.2.45"),
    EntityFacts("ip:198.51.100.10", "ip", "198.51.100.10", {"hostName": "PRX-ZH-01"}),
    EntityFacts("ip:203.0.113.47", "ip", "203.0.113.47"),
    EntityFacts("domain:update-check.example", "domain", "update-check.example"),
)


WRITER_KEYS: Final = ("identityId", "identityName", "identityCreated")


def _split(values: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    reader = {k: v for k, v in values.items() if k not in WRITER_KEYS}
    writer = {"instanceId": values["instanceId"], **{k: values[k] for k in WRITER_KEYS}}
    return reader, writer


def _instance(**overrides: str) -> CtiInstance:
    found = instance_from_attributes(*_split({**ATTRIBUTES, **overrides}))
    assert found is not None
    return found


def _objects(tlp: Tlp = Tlp.AMBER, **overrides: str) -> list[dict[str, JsonValue]]:
    return build_objects(
        _instance(**overrides),
        ticket_id="SEC-INC-48213",
        ticket_created=CREATED,
        indicator_id=INDICATOR,
        tlp=tlp,
        evidence=Evidence(),
    )


def test_the_sighting_id_and_its_key_are_stable() -> None:
    first = sighting_id("cti-test", "SEC-INC-48213", INDICATOR)

    assert first == sighting_id("cti-test", "SEC-INC-48213", INDICATOR)
    assert first != sighting_id("cti-test", "SEC-INC-48214", INDICATOR)
    assert first != sighting_id("cti-other", "SEC-INC-48213", INDICATOR)
    assert sighting_of_key(run_key(first)) == first
    assert sighting_of_key("client-key-0001") is None
    assert ":" in run_key(first)


def test_the_envelope_is_deterministic() -> None:
    assert envelope_sha256(_objects()) == envelope_sha256(_objects())
    assert envelope_sha256(_objects()) != envelope_sha256(_objects(Tlp.GREEN))


@pytest.mark.parametrize(
    ("outgoing", "indicator", "expected"),
    [
        (Tlp.AMBER, None, Tlp.AMBER),
        (Tlp.GREEN, Tlp.AMBER, Tlp.AMBER),
        (Tlp.AMBER, Tlp.CLEAR, Tlp.AMBER),
        (Tlp.AMBER, Tlp.AMBER_STRICT, None),
        (Tlp.AMBER, Tlp.RED, None),
        (Tlp.RED, None, None),
    ],
)
def test_the_tlp_never_drops_below_the_indicator_and_red_never_leaves(
    outgoing: Tlp, indicator: Tlp | None, expected: Tlp | None
) -> None:
    assert sighting_tlp(outgoing, indicator) is expected


def test_red_and_amber_strict_cannot_even_be_built() -> None:
    with pytest.raises(ValueError, match="never leaves"):
        _objects(Tlp.RED)
    with pytest.raises(ValueError, match="never leaves"):
        _objects(Tlp.AMBER_STRICT)


def test_the_shape_is_exactly_a_knots_sighting() -> None:
    instance = _instance()
    good = _objects()
    assert shape_problem(good, instance) is None

    observed = [dict(o) for o in good]
    observed[1]["observed_data_refs"] = ["observed-data--1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f"]
    unsighted = [dict(o) for o in good]
    del unsighted[1]["where_sighted_refs"]
    marking: list[dict[str, JsonValue]] = [
        *good,
        {"type": "marking-definition", "spec_version": "2.1", "id": TLP_2_IDS[Tlp.AMBER]},
    ]
    other = [dict(o) for o in good]
    other[1]["created_by_ref"] = "identity--2c4e6f81-0b3d-5f5c-9e70-1b2d4f6c8e01"
    tlp_2_only = [dict(o) for o in good]
    tlp_2_only[1]["object_marking_refs"] = [TLP_2_IDS[Tlp.AMBER]]
    for broken in (observed, unsighted, marking, other, tlp_2_only, good[1:]):
        assert shape_problem(broken, instance) is not None


def test_an_instance_needs_one_publish_collection_and_the_identity() -> None:
    assert instance_from_attributes(*_split({**ATTRIBUTES, "publishCollections": ""})) is None
    assert instance_from_attributes(*_split({**ATTRIBUTES, "publishCollections": "a1,b2"})) is None
    assert instance_from_attributes(*_split({**ATTRIBUTES, "identityId": "indicator--x"})) is None
    assert instance_from_attributes(*_split({**ATTRIBUTES, "identityCreated": "no"})) is None
    reader, writer = _split(dict(ATTRIBUTES))
    assert instance_from_attributes(reader, {**writer, "instanceId": "cti-other"}) is None


def test_internal_values_are_the_banks_never_the_indicators() -> None:
    values = internal_values(ENTITIES, ZONES)

    for value in (
        "laptop-zh-0412",
        "laptop-zh-0412.corp.example-privatbank.example",
        "jmeier",
        "jmeier@example-privatbank.example",
        "example-privatbank.example",
        "192.0.2.45",
        "198.51.100.10",
        "prx-zh-01",
        "7f3c2a91",
    ):
        assert value in values, value
    for value in ("203.0.113.47", "update-check.example", "windows 11", "zurich"):
        assert value not in values, value


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("LAPTOP-ZH-0412", id="host name"),
        pytest.param("laptop-zh-0412.corp.example-privatbank.example", id="FQDN"),
        pytest.param("192.0.2.45", id="internal IP"),
        pytest.param("jmeier", id="login"),
        pytest.param("jmeier@example-privatbank.example", id="mail address"),
        pytest.param("PRX-ZH-01", id="host name of an internal IP"),
    ],
)
def test_a_sighting_with_an_internal_value_leaks(name: str) -> None:
    values = internal_values(ENTITIES, ZONES)

    assert leaks(_objects(identityName=f"Bank {name}"), values)


def test_a_knots_sighting_leaks_nothing() -> None:
    values = internal_values(ENTITIES, ZONES)
    hex_digits_and_words = frozenset({"ace", "org"})

    assert not leaks(_objects(), values)
    assert not leaks(_objects(), hex_digits_and_words)


def test_quoted_identifiers_become_entity_ids() -> None:
    text = (
        "C2 `203.0.113.47` (`update-check.example`) on `device:LAPTOP-ZH-0412`, `jmeier@x.example`"
    )

    assert quoted_ids(text) == [
        "ip:203.0.113.47",
        "domain:update-check.example",
        "device:laptop-zh-0412",
    ]
