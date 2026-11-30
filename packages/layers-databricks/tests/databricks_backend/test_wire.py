"""The wire: the registered statements, the definition the broker enforces, the token
never leaking (``leak_secret``), and how the adapter is found and refused."""

import json
import logging
from pathlib import Path
from typing import Final

import httpx
import pytest
import structlog
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import EgressPolicy
from vibesoar_connector_sdk.errors import ConnectorError
from vibesoar_connectors_mock.databricks import statement_text
from vibesoar_contracts.enums import Classification
from vibesoar_layers.conformance.adapters import find_adapter
from vibesoar_layers.conformance.grants import PRINCIPAL_NAMES, LakehousePrincipal
from vibesoar_layers.settings import BronzeSettings
from vibesoar_layers_databricks.adapter import DatabricksAdapter
from vibesoar_layers_databricks.client import LakehouseCallError
from vibesoar_layers_databricks.definition import PROVEN, REQUESTS, definition
from vibesoar_layers_databricks.settings import (
    DatabricksSettings,
    DatabricksSettingsError,
    load_settings,
)
from vibesoar_layers_databricks.statements import COUNT_ALL, HELD, STATEMENTS
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld

from .conftest import Sessions, make_adapter

TOKEN: Final = "MARKERACCESS-0123456789abcdef"  # noqa: S105 - a test marker
SECRET: Final = "MARKERSECRET-0123456789abcdef"  # noqa: S105 - a test marker
WORKSPACE: Final = "https://adb-1234567890123456.7.azuredatabricks.example"
TOKEN_URL: Final = f"{WORKSPACE}/oidc/v1/token"


@pytest.mark.parametrize("catalog", ["knots_prod", "knots_test"])
def test_the_statements_are_exactly_what_the_model_answers(catalog: str) -> None:
    for statement in STATEMENTS:
        assert statement.text(catalog) == statement_text(statement.name, catalog)


def test_the_definition_is_code_and_proven_only_for_its_select_post() -> None:
    compiled = definition()
    assert set(compiled.requests) == {r.name for r in REQUESTS}
    assert {"statement"} == PROVEN
    writes = {n for n, r in compiled.requests.items() if r.effect.value == "write"}
    assert writes == {"bronze_put", "silver_put"}
    assert compiled.auth.scheme.value == "oauth2_client_credentials"
    tenant_header_only_on_demo_stacks = compiled.headers
    assert not tenant_header_only_on_demo_stacks
    assert definition(tenant_header=True).headers


def test_the_default_shipper_is_the_reference_principal_per_environment() -> None:
    shipper = PRINCIPAL_NAMES[LakehousePrincipal.SHIPPER]
    assert DatabricksSettings.model_validate({}).shipper == f"{shipper}-prod"
    test = DatabricksSettings.model_validate({"catalog": "knots_test"})
    assert test.shipper == f"{shipper}-test"


def test_a_cap_above_confidential_is_refused_at_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_LAYERS_DATABRICKS_CAP", "cid")
    with pytest.raises(DatabricksSettingsError) as refused:
        load_settings()
    assert "cid" not in str(refused.value)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    loader_fails_closed = find_adapter("databricks")
    assert loader_fails_closed is None


def test_the_entry_point_finds_the_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    found = find_adapter("databricks")
    assert isinstance(found, DatabricksAdapter)
    assert found.classification_cap is Classification.CONFIDENTIAL
    assert found.configuration()["clientId"] == "sp-knots-shipper-prod"


def test_without_an_egress_allowlist_in_production_the_adapter_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "production")
    assert find_adapter("databricks") is None


async def test_decommission_counts_what_the_backend_still_holds(
    sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    adapter = make_adapter(lakehouse)
    backend = adapter.backend(sessions)
    assert await adapter.remaining(backend) == 0
    statements = list(adapter.purge_statements())
    assert "DELETE FROM knots_prod.bronze.events" in statements
    assert all(";" not in s for s in statements)


def leak_secret(request: httpx.Request) -> httpx.Response:
    """A workspace that echoes the credential it got: in a header, a value, a key, and as
    its error code. The secret goes as ``client_secret_post``, to the token URL only."""
    if request.url.path.endswith("/oidc/v1/token"):
        form = request.content.decode()
        assert SECRET in form
        return httpx.Response(
            200, json={"access_token": TOKEN, "token_type": "Bearer", "expires_in": 3600}
        )
    credential = request.headers.get("authorization", "")
    if request.method == "PUT":
        return httpx.Response(400, json={"error_code": credential.removeprefix("Bearer ")})
    body = {
        "statement_id": "s-1",
        "status": {"state": "SUCCEEDED"},
        "manifest": {
            "format": "JSON_ARRAY",
            "schema": {"columns": [{"name": "row_count"}]},
            "total_chunk_count": 1,
            "truncated": False,
        },
        "result": {"chunk_index": 0, "data_array": [[credential]]},
        credential: "as a key",
    }
    return httpx.Response(200, headers={"X-Echo": credential}, json=body)


def _leaky_adapter(tmp_path: Path) -> DatabricksAdapter:
    secrets_file = tmp_path / "secrets.json"
    secrets_file.write_text(json.dumps({"layers-databricks/api-token": SECRET}), encoding="utf-8")
    product = httpx.MockTransport(leak_secret)
    return DatabricksAdapter(
        DatabricksSettings.model_validate(
            {"workspace_url": WORKSPACE, "token_url": TOKEN_URL, "client_id": "knots-shipper"}
        ),
        secrets=DevFileSecretsProvider(secrets_file),
        egress=EgressPolicy([".azuredatabricks.example"]),
        transport=product,
        token_transport=product,
        bronze=BronzeSettings(),
    )


async def test_the_token_never_reaches_an_answer_a_log_an_exception_or_a_repr(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The token was sent, and the workspace's echo of it was redacted."""
    caplog.set_level(logging.DEBUG)
    adapter = _leaky_adapter(tmp_path)
    client = adapter.client()
    with structlog.testing.capture_logs() as entries:
        rows = await client.execute(COUNT_ALL, {})
        with pytest.raises(LakehouseCallError) as wrong_columns:
            await client.execute(HELD, {"ids": "a"})
        with pytest.raises(ConnectorError) as upload:
            await client.put_bronze("sentinel", "2026-11-03", "f.ndjson.gz", b"x", "0" * 64)
        with pytest.raises(ConnectorError) as silver:
            await client.put_silver("signals", "2026-11-03", "s.ndjson.gz", b"x", "1" * 64)
    backend = adapter.backend(async_sessionmaker())
    assert rows == [["Bearer [redacted]"]]
    texts = [
        str(wrong_columns.value),
        str(upload.value),
        str(silver.value),
        repr(adapter),
        repr(client),
        repr(client.broker),
        repr(backend),
        *(r.getMessage() for r in caplog.records),
        *(repr(e) for e in entries),
    ]
    for text in texts:
        assert TOKEN not in text
        assert SECRET not in text
    assert upload.value.__cause__ is None
    assert upload.value.__context__ is None
