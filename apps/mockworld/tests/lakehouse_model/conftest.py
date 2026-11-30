"""The lakehouse under test: the shared fixture, and rows as LY-031 will ship them.

The rows are built with ``vibesoar_layers`` itself (``BronzeRow``, ``export_row``,
``ndjson_line``), so the model is proven against the real export schema, not a copy.
They are synthetic and fictional: a documentation address, an ``.example`` mailbox, and a
marker value that must never appear in an answer, a digest or a log line.
"""

import gzip
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final
from uuid import uuid4

import httpx
import pytest

from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    DATABRICKS,
    SHIPPER,
    TENANT_HEADER,
    LakehousePrincipal,
)
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_layers.backend import BronzeRow
from vibesoar_layers.bronze import canonical, sha256_hex
from vibesoar_layers.export import export_row, ndjson_line
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world

MARKER: Final = "LY030-MARKER-7f3c"
"""A value inside every payload; never in an answer, a digest or a log line."""
START: Final = datetime(2026, 11, 3, 10, 0, tzinfo=UTC)
SOURCE: Final = "defender-xdr"


@pytest.fixture
def lakehouse(tmp_path: Path) -> LakehouseWorld:
    return lakehouse_world(tmp_path, start=START)


def bronze_row(
    received_at: datetime,
    *,
    source: str = SOURCE,
    testing: bool = False,
    n: int = 0,
    classification: Classification = Classification.CONFIDENTIAL,
) -> BronzeRow:
    payload = {
        "title": f"{MARKER} alert {n}",
        "sender": "invoice@billing.example",
        "address": "203.0.113.47",
    }
    text = canonical(payload).decode("utf-8")
    return BronzeRow(
        id=uuid4(),
        received_at=received_at,
        source_id=source,
        event_kind="alert",
        occurred_at=received_at - timedelta(seconds=30),
        payload_bytes=len(text.encode("utf-8")),
        payload_sha256=sha256_hex(text.encode("utf-8")),
        classification=classification,
        outcome=BronzeOutcome.EMITTED,
        step=BronzeStep.FLOW,
        transport_id=f"transport-{MARKER}-{n}",
        entity_ids=("device:laptop-zh-0412", "ip:203.0.113.47"),
        payload=text,
        testing=testing,
        flow_id="defender-xdr-normalise",
        flow_version=3,
        connector_version=2,
        request_name="alerts.list",
    )


def rows_at(
    hour: datetime, count: int, *, source: str = SOURCE, testing: bool = False
) -> list[BronzeRow]:
    return [
        bronze_row(hour + timedelta(minutes=5 + i), n=i, source=source, testing=testing)
        for i in range(count)
    ]


def ndjson_gz(rows: Sequence[BronzeRow]) -> bytes:
    return gzip.compress(b"".join(ndjson_line(export_row(row)) for row in rows))


def landing(
    rows: Sequence[BronzeRow], *, catalog: str = "knots_prod", name: str | None = None
) -> str:
    first = rows[0]
    day = first.received_at.astimezone(UTC).date().isoformat()
    ordered = sorted(str(r.id) for r in rows)
    file_name = name or f"{ordered[0]}-{ordered[-1]}-{sha256_hex(ndjson_gz(rows))}.ndjson.gz"
    return f"/Volumes/{catalog}/bronze/landing/{first.source_id}/{day}/{file_name}"


def bearer(token: str, tenant: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if tenant is not None:
        headers[TENANT_HEADER] = tenant
    return headers


async def put(
    lakehouse: LakehouseWorld,
    path: str,
    data: bytes,
    *,
    principal: LakehousePrincipal = SHIPPER,
    overwrite: bool = False,
) -> httpx.Response:
    token = await lakehouse.access_token(principal)
    async with lakehouse.client() as http:
        return await http.put(
            DATABRICKS.file_path(path),
            content=data,
            params={"overwrite": "true"} if overwrite else None,
            headers={**bearer(token), "Content-Type": "application/octet-stream"},
        )


async def ship(
    lakehouse: LakehouseWorld,
    rows: Sequence[BronzeRow],
    *,
    catalog: str = "knots_prod",
    name: str | None = None,
) -> str:
    """Land ``rows`` as one file and return its volume path."""
    path = landing(rows, catalog=catalog, name=name)
    answer = await put(lakehouse, path, ndjson_gz(rows))
    assert answer.status_code == 204, answer.text
    return path


async def admin_token(lakehouse: LakehouseWorld) -> str:
    return (await lakehouse.admin_secrets.get(ADMIN_TOKEN_REF)).get_secret_value()


def rows_of(answer: httpx.Response) -> list[list[str | None]]:
    body = answer.json()
    assert answer.status_code == 200, body
    assert body["status"]["state"] == "SUCCEEDED"
    data = body["result"]["data_array"]
    assert isinstance(data, list)
    return data
