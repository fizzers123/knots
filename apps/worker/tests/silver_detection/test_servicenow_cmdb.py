"""NB-031: ``silver-servicenow-cmdb`` on the demo world equals today's reads and the sync.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.cmdb_services``: the services the inventory sync's parser keeps
  (``vibesoar_worker.inventory.models.normalise``: ``CmdbService``, the first of duplicate
  numbers wins), field for field, with as many rejects as the sync counts for them.

Malformed items are added to the world's page (synthetic, fictional).
"""

from pathlib import Path
from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_contracts.silver import ServiceRecord
from vibesoar_worker.inventory.models import CmdbService, normalise

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "servicenow-cmdb"
Json = dict[str, JsonValue]


def _service(number: str, **fields: JsonValue) -> Json:
    return {
        "sys_class_name": "cmdb_ci_service_business",
        "number": number,
        "name": "NB-031 synthetic service",
        "short_description": "Synthetic.",
        "busines_criticality": "4 - not critical",
        "u_data_classification": "Internal",
        "owned_by": {"user_name": "nammann", "name": "Nadia Ammann"},
        "u_business_unit": "IT Workplace Services",
        **fields,
        "@knots.entity": {
            "entityId": f"service:{number.lower()}",
            "kind": "service",
            "displayName": "NB-031 synthetic service",
        },
    }


CMDB_CI: Final = Extra(
    "/table/cmdb_ci",
    "result",
    after=(
        _service("AA-9031", busines_criticality="9 - unheard of"),
        _service("AA-1042", name="A second Client Workplace"),
        _service("AA-9032", owned_by={"user_name": "Not Valid", "name": "X"}),
        _service("AA-9033", busines_criticality="tier1", u_data_classification="cid"),
    ),
)


def expected(today: Today) -> tuple[list[ServiceRecord], int]:
    """The sync's services and its rejects among them."""
    services = [i.attributes for i in today.inventory if i.kind.value == "service"]
    snapshot = normalise(services, [], [])
    records = [
        ServiceRecord(
            source_id=SOURCE,
            service_id=s.id,
            entity_id=s.entity_id,
            name=s.name,
            description=s.description,
            criticality=s.criticality,
            data_classification=s.data_classification,
            owner_id=s.owner_id,
            owner_name=s.owner_name,
            business_unit=s.business_unit,
        )
        for s in snapshot.services.values()
    ]
    return records, snapshot.rejected


def rejected_items(today: Today, silver: Silver) -> set[str]:
    """The sealed items of the services the sync drops: invalid, or a repeated number."""
    seen: set[str] = set()
    dropped: set[str] = set()
    positions: dict[str, int] = {}
    for item in today.inventory:
        if item.kind.value != "service":
            continue
        index = positions.get(item.entity_id, 0)
        positions[item.entity_id] = index + 1
        sealed = silver.by_entity[item.entity_id][index]
        try:
            number = CmdbService.model_validate(item.attributes).number
        except ValidationError:
            dropped.add(sealed)
            continue
        if number in seen:
            dropped.add(sealed)
        seen.add(number)
    return dropped


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    today = await read_today(SOURCE, tmp_path, [CMDB_CI])
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.inventory) == 190
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_services_are_what_the_inventory_sync_keeps(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    records, rejected = expected(today)
    assert [ServiceRecord.model_validate(r) for r in silver.records("cmdb_services")] == records
    assert "AA-9033" in {r.service_id for r in records}
    assert next(r for r in records if r.service_id == "AA-1042").name == "Client Workplace"
    assert rejected == 3
    assert len(silver.result.rejected) == rejected
    assert set(silver.result.rejected) == rejected_items(today, silver)
    assert sorted(silver.result.rejected.values()) == ["duplicate", "schema", "schema"]
