"""LY-033's per-environment shippers (``sp-knots-shipper-<env>``, LY-031's default client
id): each holds the grants of its own catalog only, and ``entities_daily`` rows are named
by ``entity_id`` (``infra/lakehouse/databricks/tables.json``)."""

import gzip
import json

import pytest

from vibesoar_connectors_mock.databricks import GRANTS, LakehouseError
from vibesoar_connectors_mock.remote.wire import DATABRICKS, SHIPPER, SHIPPER_PROD, SHIPPER_TEST
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld


def test_each_environment_shipper_holds_only_its_own_catalog() -> None:
    prod, test = GRANTS[SHIPPER_PROD.client_id], GRANTS[SHIPPER_TEST.client_id]
    assert prod | test == GRANTS[SHIPPER.client_id]
    assert not any("knots_test" in securable for _privilege, securable in prod)
    assert not any("knots_prod" in securable for _privilege, securable in test)
    assert DATABRICKS.principal("sp-knots-shipper-prod") is SHIPPER_PROD


async def test_the_prod_shipper_gets_a_token_and_cannot_write_test(
    lakehouse: LakehouseWorld,
) -> None:
    token = await lakehouse.access_token(SHIPPER_PROD)
    assert lakehouse.model.principal_of(token) == SHIPPER_PROD.client_id
    with pytest.raises(LakehouseError) as refused:
        lakehouse.model.put_file(
            SHIPPER_PROD.client_id,
            "/Volumes/knots_test/bronze/landing/sentinel/2026-11-03/f.ndjson.gz",
            b"x",
            overwrite=True,
        )
    assert refused.value.status == 403


def test_an_entities_daily_file_loads_by_entity_id(lakehouse: LakehouseWorld) -> None:
    line = {
        "snapshot_date": "2026-11-03",
        "entity_id": "user:jmeier",
        "kind": "user",
        "attributes": "{}",
        "sources": ["entra-id"],
    }
    data = gzip.compress(json.dumps(line).encode() + b"\n")
    lakehouse.model.put_file(
        SHIPPER_PROD.client_id,
        "/Volumes/knots_prod/bronze/landing/_silver/entities_daily/2026-11-03/e.ndjson.gz",
        data,
        overwrite=True,
    )
    report = lakehouse.run_ingest()
    assert (report.files_loaded, report.rows_loaded) == (1, 1)
    assert lakehouse.model.silver("knots_prod", "entities_daily")[0]["entity_id"] == "user:jmeier"
