"""The conformance suite of ADR 0019 section 5.3, ``databricks`` parametrisation, against
the mock world's model (LY-031 acceptance: "passes in make check").

A recording transport sits in front of the instance's broker for the whole suite: every
upload's bytes are opened, and only export-schema columns ever left, only for rows at or
below the cap, only to the instance's host.
"""

import gzip
import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
import structlog

from vibesoar_contracts.layers import ConformanceCase
from vibesoar_layers.bronze import hour_of
from vibesoar_layers.conformance import ORDER, run_suite
from vibesoar_layers.conformance.adapters import adapter_sha256
from vibesoar_layers.export import EXPORT_FIELDS
from vibesoar_layers_databricks.adapter import DatabricksAdapter
from vibesoar_layers_databricks.harness import DatabricksHarness
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld

from .conftest import Sessions
from .rows import items, record, seal


async def test_the_suite_passes_against_the_model(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    harness = adapter.harness(sessions)
    run = await run_suite(harness)
    failed = {r.case.value: r.message for r in run.results if not r.passed}
    assert failed == {}
    assert run.passed
    assert {r.case for r in run.results} == set(ORDER)
    assert lakehouse.events(), "the suite shipped rows into the model"


async def test_only_export_columns_of_rows_within_the_cap_left(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    """The backend's side agrees: every landed line has exactly the export columns and a
    classification at or below the cap."""
    harness = adapter.harness(sessions)
    assert isinstance(harness, DatabricksHarness)
    run = await run_suite(harness)
    assert run.passed
    calls = harness.outbound()
    uploads = [c for c in calls if c.ids]
    assert uploads, "files left"
    assert {c.host for c in calls} == {"mock-world"}
    allowed = frozenset(EXPORT_FIELDS)
    assert all(c.fields == allowed for c in uploads)
    for item in lakehouse.files():
        for line in gzip.decompress(item.data).splitlines():
            record = json.loads(line)
            assert set(record) == allowed
            assert record["classification"] in {"internal", "confidential"}


async def test_the_token_and_the_client_secret_never_reach_a_log_or_a_message(
    adapter: DatabricksAdapter,
    sessions: Sessions,
    lakehouse: LakehouseWorld,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    with structlog.testing.capture_logs() as entries:
        run = await run_suite(adapter.harness(sessions))
    assert run.passed
    secret = await lakehouse.client_secret()
    issued = list(lakehouse.model._tokens)
    assert issued, "the broker fetched a token"
    text = "\n".join(
        [r.getMessage() for r in caplog.records]
        + [repr(e) for e in entries]
        + [r.message or "" for r in run.results]
        + [repr(adapter), repr(adapter.client()), repr(adapter.client().broker)]
    )
    assert secret not in text
    assert all(token not in text for token in issued)


def test_the_configuration_hash_names_no_secret(adapter: DatabricksAdapter) -> None:
    configuration = adapter.configuration()
    assert "secretRef" not in configuration
    assert "layers-databricks/api-token" not in json.dumps(configuration)
    assert adapter_sha256(adapter) == adapter_sha256(adapter)


@pytest.mark.parametrize("case", [c for c in ORDER if c is not ConformanceCase.NO_VALUES_IN_LOGS])
async def test_each_case_passes_alone(
    adapter: DatabricksAdapter, sessions: Sessions, case: ConformanceCase
) -> None:
    run = await run_suite(adapter.harness(sessions), cases={case})
    assert [(r.case, r.passed, r.message) for r in run.results] == [(case, True, None)]


async def test_the_suite_passes_beside_live_data_in_sealed_hours(
    adapter: DatabricksAdapter, sessions: Sessions
) -> None:
    """A deployment has live rows and seals in the very hours the cases use: the harness's
    synthetic sources never meet them (``vs-layers conformance`` in a deployment)."""
    now = datetime.now(UTC)
    recent = hour_of(now) - timedelta(hours=3) + timedelta(minutes=10)
    for source in ("sentinel", "defender-xdr", "defender-office", "entra-id-protection"):
        await record(sessions, items(source, recent, 2))
        await record(sessions, items(source, now - timedelta(days=15, hours=6), 2))
        await seal(sessions, source, hour_of(recent))
    run = await run_suite(adapter.harness(sessions), now=now)
    assert {r.case.value: r.message for r in run.results if not r.passed} == {}
