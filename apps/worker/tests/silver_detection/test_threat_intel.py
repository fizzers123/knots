"""NB-031: ``silver-threat-intel`` on the demo world equals today's reads.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.intel_indicators``: no code reads the platform's inventory today (indicators
  are asked through the ``indicator`` query kind, which has no result model), so the
  projection is the contract's own: every indicator ``IndicatorRecord`` accepts with the
  platform's type and TLP labels mapped, the others rejected. The contract's validators
  decide here, not the notebook's models.

Malformed items are added to the world's page (synthetic, fictional).
"""

from pathlib import Path
from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_connector_sdk import InventoryItem
from vibesoar_contracts.silver import IndicatorRecord

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "threat-intel"
Json = dict[str, JsonValue]
TYPES: Final = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "sha256": "file_sha256"}
TLP: Final = {
    "clear": "clear",
    "white": "clear",
    "green": "green",
    "amber": "amber",
    "amber+strict": "amber_strict",
    "red": "red",
}
FILE_HASH: Final = "a" * 64


def _indicator(entity_id: str, **attributes: JsonValue) -> Json:
    kind, _, key = entity_id.partition(":")
    return {
        "labels": ["c2"],
        "confidence": 50,
        "tlp": "amber",
        "firstSeen": "2026-10-01T00:00:00Z",
        "lastSeen": "2026-10-20T00:00:00Z",
        **attributes,
        "@knots.entity": {"entityId": entity_id, "kind": kind, "displayName": key},
    }


INDICATORS: Final = Extra(
    "/indicators",
    "data",
    after=(
        _indicator(f"file:{FILE_HASH}", value=FILE_HASH, type="sha256", tlp="WHITE"),
        _indicator("domain:nb031-url.example", value="https://nb031-url.example/", type="url"),
        _indicator("ip:192.0.2.200", value="192.0.2.200", type="ipv4", confidence=150),
        _indicator("ip:192.0.2.201", value="192.0.2.201", type="ipv4", labels=["Not A Slug"]),
        _indicator("domain:nb031-mismatch.example", value="192.0.2.202", type="ipv4"),
        _indicator("ip:192.0.2.203", value="192.0.2.203", type="ipv4", tlp="purple"),
        _indicator(
            "ip:192.0.2.204",
            value="192.0.2.204",
            type="ipv4",
            firstSeen="2026-10-20T00:00:00Z",
            lastSeen="2026-10-01T00:00:00Z",
        ),
    ),
)


def project(item: InventoryItem) -> IndicatorRecord | None:
    """The contract's record of one indicator, or ``None`` when the contract refuses it."""
    attributes = item.attributes
    kind = TYPES.get(str(attributes.get("type")))
    tlp = attributes.get("tlp")
    mapped = None if tlp is None else TLP.get(str(tlp).lower())
    if kind is None or (tlp is not None and mapped is None):
        return None
    try:
        return IndicatorRecord.model_validate(
            {
                "sourceId": SOURCE,
                "entityId": item.entity_id,
                "indicatorType": kind,
                "value": attributes.get("value"),
                "labels": attributes.get("labels", []),
                "malwareFamily": attributes.get("malwareFamily"),
                "confidence": attributes.get("confidence"),
                "tlp": mapped,
                "firstSeen": attributes.get("firstSeen"),
                "lastSeen": attributes.get("lastSeen"),
            }
        )
    except ValidationError:
        return None


def expected(today: Today) -> tuple[list[IndicatorRecord], set[str]]:
    records: list[IndicatorRecord] = []
    rejected: set[str] = set()
    for item in today.inventory:
        found = project(item)
        if found is None:
            rejected.add(item.entity_id)
        else:
            records.append(found)
    return records, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    today = await read_today(SOURCE, tmp_path, [INDICATORS])
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.inventory) == 11
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_indicators_are_what_the_contract_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    records, rejected = expected(today)
    found = [IndicatorRecord.model_validate(r) for r in silver.records("intel_indicators")]
    assert found == records
    assert "ip:203.0.113.47" in {r.entity_id for r in records}
    assert f"file:{FILE_HASH}" in {r.entity_id for r in records}
    assert rejected == {
        "domain:nb031-url.example",
        "ip:192.0.2.200",
        "ip:192.0.2.201",
        "domain:nb031-mismatch.example",
        "ip:192.0.2.203",
        "ip:192.0.2.204",
    }
    assert set(silver.result.rejected) == {i for e in rejected for i in silver.by_entity[e]}
    assert set(silver.result.rejected.values()) == {"schema"}
