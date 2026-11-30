"""Named statements and the paging strategy ``statement_chunks`` (LY-032).

Two halves:

- against the mock world's Databricks model, in process (``lakehouse_fixture``): the
  ``databricks-lakehouse`` definition as it ships, through ``DeclarativeConnector`` and
  OAuth M2M, answers both hunt templates and the peer baseline, pages over result chunks
  and sends exactly the statement the model registered;
- against a scripted product: the next-chunk links the broker refuses (CG3), the answers
  it refuses (CG8), the template it picks and the entity kind it requires.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import pytest

from vibesoar_connector_sdk import ConnectorUnavailableError, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    BrokerResponseError,
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    OAuthClient,
    RequestBroker,
)
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds.lakehouse import hunt_row
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.databricks import normalise, statement_text
from vibesoar_connectors_mock.remote.wire import HUNTER
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world
from vibesoar_mockworld.settings import MockWorldSettings

from .conftest import Product

ROOT: Final = Path(__file__).resolve().parents[4]
DEFINITION: Final = ROOT / "connectors" / "databricks-lakehouse"
BASE: Final = "/databricks/api/2.0/sql"
PROVEN: Final = frozenset({"hunt", "peer_baseline"})
NOW: Final = datetime(2026, 11, 6, 9, 0, tzinfo=UTC)


def compiled() -> CompiledDefinition:
    return read_directory(DEFINITION).compile().compiled


def lakehouse_connector(world: LakehouseWorld) -> DeclarativeConnector:
    instance = ConnectorInstance(
        connector_id="databricks-lakehouse",
        base_url="http://mock-world",
        attributes={"tenant": world.tenant},
        secret_refs={"api-token": "databricks-lakehouse/api-token"},
        oauth=OAuthClient(token_url=world.token_url, client_id=HUNTER.client_id, scope="all-apis"),
    )
    egress = EgressPolicy(["mock-world"])
    transport = HttpTransport(
        "http://mock-world",
        world.secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=world.transport,
        egress=egress,
    )
    definition = compiled()
    broker = RequestBroker(
        instance,
        definition,
        world.secrets,
        transport,
        proven=PROVEN,
        token_transport=world.transport,
    )
    return DeclarativeConnector(definition, broker)


@pytest.fixture
def world(tmp_path: Path) -> LakehouseWorld:
    return lakehouse_world(tmp_path, start=NOW)


def window(days: int) -> dict[str, JsonValue]:
    return {
        "since": (NOW - timedelta(days=days)).isoformat().replace("+00:00", "Z"),
        "until": NOW.isoformat().replace("+00:00", "Z"),
    }


def test_every_statement_is_the_one_the_model_registered() -> None:
    statements = {
        **compiled().requests["hunt"].statements,
        **compiled().requests["peer_baseline"].statements,
    }
    registered = {
        "sign_ins_of_user": "hunt.sign_ins_of_user",
        "proxy_hits_to_ip": "hunt.proxy_hits_to_ip",
        "peer_baseline": "ueba.peer_baseline",
    }
    assert set(statements) == set(registered)
    for name, statement in statements.items():
        assert normalise(statement.text) == statement_text(registered[name])


async def test_sign_ins_of_a_user_over_180_days(world: LakehouseWorld) -> None:
    connector = lakehouse_connector(world)
    params = {"templateId": "sign_ins_of_user", "entityId": "user:jmeier", **window(180)}
    answer = await connector.query("hunt", params)
    assert answer.items
    assert not answer.truncated
    rows = [hunt_row(item) for item in answer.items]
    assert all(row.entity_ids[0] == "user:jmeier" for row in rows)
    assert {e.split(":")[0] for row in rows for e in row.entity_ids} == {"user", "ip"}
    assert all(row.count >= 1 for row in rows)
    assert [r.at for r in rows] == sorted(r.at for r in rows)


async def test_proxy_hits_to_the_c2_address(world: LakehouseWorld) -> None:
    connector = lakehouse_connector(world)
    params = {"templateId": "proxy_hits_to_ip", "entityId": "ip:203.0.113.47", **window(365)}
    answer = await connector.query("hunt", params)
    rows = [hunt_row(item) for item in answer.items]
    assert rows
    assert {tuple(row.entity_ids) for row in rows} == {
        ("ip:203.0.113.47", "device:laptop-zh-0412", "user:jmeier")
    }


async def test_peer_baseline_of_a_group(world: LakehouseWorld) -> None:
    connector = lakehouse_connector(world)
    since = (NOW - timedelta(days=180)).date().isoformat()
    params = {"peerGroupId": "group:gg-zh-finance", "since": since, "until": NOW.date().isoformat()}
    answer = await connector.query("peer_baseline", params)
    metrics = {item["metric"] for item in answer.items}
    assert metrics == {"proxy_hits", "sign_ins"}
    assert all(item["members"] == "3" for item in answer.items)


async def test_rows_over_several_chunks_are_one_answer(tmp_path: Path) -> None:
    settings = MockWorldSettings(lakehouse_chunk_rows=2)
    world = lakehouse_world(tmp_path, start=NOW, settings=settings)
    connector = lakehouse_connector(world)
    params = {"templateId": "sign_ins_of_user", "entityId": "user:jmeier", **window(366)}
    answer = await connector.query("hunt", params)
    full = await lakehouse_connector(lakehouse_world(tmp_path / "b", start=NOW)).query(
        "hunt", params
    )
    assert len(answer.items) > 2
    assert answer.items == full.items


async def test_a_lakehouse_outage_is_an_unavailable_connector(world: LakehouseWorld) -> None:
    connector = lakehouse_connector(world)
    params = {"templateId": "sign_ins_of_user", "entityId": "user:jmeier", **window(30)}
    with world.outage(), pytest.raises(ConnectorUnavailableError):
        await connector.query("hunt", params)


TOKEN_URL: Final = "http://mock-world/databricks/oidc/v1/token"  # noqa: S105 - a URL


def answer(
    rows: list[list[str | None]],
    *,
    columns: tuple[str, ...] = ("user_id", "ip_id", "first_seen", "sign_ins"),
    state: str = "SUCCEEDED",
    statement_id: str = "01ef-aaaa",
    link: str | None = None,
    truncated: bool = False,
) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {"chunk_index": 0, "data_array": [list(r) for r in rows]}
    if link is not None:
        result |= {"next_chunk_index": 1, "next_chunk_internal_link": link}
    return {
        "statement_id": statement_id,
        "status": {"state": state},
        "manifest": {
            "format": "JSON_ARRAY",
            "schema": {"columns": [{"name": c} for c in columns]},
            "truncated": truncated,
        },
        "result": result,
    }


ROW: Final[list[str | None]] = ["user:jmeier", "ip:198.51.100.10", "2026-10-01T07:00:00Z", "3"]
CHUNK_PATH: Final = f"{BASE}/statements/01ef-aaaa/result/chunks/1"


def scripted(tmp_path: Path, product: Product) -> DeclarativeConnector:
    path = tmp_path / "secrets.json"
    path.write_text('{"databricks-lakehouse/api-token": "cs-test-secret-0000"}')
    secrets = DevFileSecretsProvider(path)

    def token(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"access_token": "at-test-token", "token_type": "Bearer", "expires_in": 3600}
        )

    instance = ConnectorInstance(
        connector_id="databricks-lakehouse",
        base_url="http://mock-world",
        attributes={"tenant": "prod"},
        secret_refs={"api-token": "databricks-lakehouse/api-token"},
        oauth=OAuthClient(token_url=TOKEN_URL, client_id=HUNTER.client_id),
    )
    transport = HttpTransport(
        "http://mock-world",
        secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(product),
        egress=EgressPolicy(["mock-world"]),
    )
    definition = compiled()
    broker = RequestBroker(
        instance,
        definition,
        secrets,
        transport,
        proven=PROVEN,
        token_transport=httpx.MockTransport(token),
    )
    return DeclarativeConnector(definition, broker)


HUNT: Final[dict[str, JsonValue]] = {
    "templateId": "sign_ins_of_user",
    "entityId": "user:jmeier",
    "since": "2026-05-10T00:00:00Z",
    "until": "2026-11-06T00:00:00Z",
}


async def test_the_body_carries_the_template_and_typed_parameters_only(tmp_path: Path) -> None:
    product = Product(httpx.Response(200, json=answer([ROW])))
    await scripted(tmp_path, product).query("hunt", HUNT)
    (sent,) = product.bodies()
    assert isinstance(sent, dict)
    statement = compiled().requests["hunt"].statements["sign_ins_of_user"]
    assert sent["statement"] == statement.text
    assert sent["parameters"] == [
        {"name": "user", "value": "user:jmeier", "type": "STRING"},
        {"name": "since", "value": "2026-05-10T00:00:00Z", "type": "TIMESTAMP"},
        {"name": "until", "value": "2026-11-06T00:00:00Z", "type": "TIMESTAMP"},
    ]
    assert sent["disposition"] == "INLINE"
    assert sent["format"] == "JSON_ARRAY"
    assert "jmeier" not in str(sent["statement"])
    assert product.requests[0].url.path == f"{BASE}/statements"


async def test_a_value_that_looks_like_sql_stays_a_parameter(tmp_path: Path) -> None:
    product = Product(httpx.Response(200, json=answer([])))
    hostile = {**HUNT, "entityId": "user:x'_OR_1=1;DROP_TABLE_t"}
    await scripted(tmp_path, product).query("hunt", hostile)
    (sent,) = product.bodies()
    assert isinstance(sent, dict)
    assert sent["statement"] == compiled().requests["hunt"].statements["sign_ins_of_user"].text
    assert "DROP" not in str(sent["statement"])


async def test_the_next_chunk_is_fetched_from_its_own_path(tmp_path: Path) -> None:
    chunk = {"chunk_index": 1, "data_array": [ROW]}
    product = Product(
        httpx.Response(200, json=answer([ROW], link=CHUNK_PATH)), httpx.Response(200, json=chunk)
    )
    result = await scripted(tmp_path, product).query("hunt", HUNT)
    assert len(result.items) == 2
    second = product.requests[1]
    assert (second.method, second.url.path, second.url.query, second.content) == (
        "GET",
        CHUNK_PATH,
        b"",
        b"",
    )


@pytest.mark.parametrize(
    "link",
    [
        "http://elsewhere.example" + CHUNK_PATH,
        f"{BASE}/statements/01ef-bbbb/result/chunks/1",
        f"{BASE}/statements/01ef-aaaa/result/chunks/2",
        CHUNK_PATH + "?row_offset=0",
        f"{BASE}/statements/01ef-aaaa/../../files/x",
        "/api/2.0/fs/files/Volumes/knots_prod/bronze/landing/x",
    ],
)
async def test_a_next_chunk_link_elsewhere_is_refused(tmp_path: Path, link: str) -> None:
    product = Product(httpx.Response(200, json=answer([ROW], link=link)))
    with pytest.raises(BrokerResponseError) as raised:
        await scripted(tmp_path, product).query("hunt", HUNT)
    assert raised.value.code is BrokerRefusal.NEXT_LINK_REFUSED
    assert len(product.requests) == 1


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        (answer([ROW], state="FAILED"), "status.state"),
        (answer([ROW], state="PENDING"), "status.state"),
        (answer([[*ROW, "extra"]]), "data_array"),
        (answer([ROW], columns=("user_id", "ip_id", "first_seen", "User Name")), "manifest"),
        ({"statement_id": "x", "status": {"state": "SUCCEEDED"}}, "manifest"),
    ],
)
async def test_an_answer_that_is_not_a_statement_result_is_refused(
    tmp_path: Path, body: dict[str, JsonValue], detail: str
) -> None:
    product = Product(httpx.Response(200, json=body))
    with pytest.raises(BrokerResponseError) as raised:
        await scripted(tmp_path, product).query("hunt", HUNT)
    assert raised.value.code is BrokerRefusal.ENVELOPE_INVALID
    assert detail.split(".")[0] in str(raised.value)


async def test_a_row_with_text_fails_the_kinds_result_model(tmp_path: Path) -> None:
    columns = ("user_id", "first_seen", "sign_ins", "display_name")
    body = answer([["user:jmeier", "2026-10-01T07:00:00Z", "3", "J. Meier"]], columns=columns)
    product = Product(httpx.Response(200, json=body))
    with pytest.raises(BrokerResponseError) as raised:
        await scripted(tmp_path, product).query("hunt", HUNT)
    assert raised.value.code is BrokerRefusal.RECORD_INVALID


async def test_the_manifest_says_when_rows_were_cut(tmp_path: Path) -> None:
    product = Product(httpx.Response(200, json=answer([ROW], truncated=True)))
    result = await scripted(tmp_path, product).query("hunt", HUNT)
    assert result.truncated


@pytest.mark.parametrize(
    ("params", "code"),
    [
        ({**HUNT, "templateId": "drop_everything"}, BrokerRefusal.NOT_OFFERED),
        ({**HUNT, "entityId": "ip:203.0.113.47"}, BrokerRefusal.INPUT_REFUSED),
        ({**HUNT, "statement": "SELECT 1"}, BrokerRefusal.PARAMS_REFUSED),
        ({**HUNT, "since": HUNT["until"]}, BrokerRefusal.PARAMS_REFUSED),
    ],
)
async def test_the_template_and_its_entity_kind_are_checked_before_sending(
    tmp_path: Path, params: dict[str, JsonValue], code: BrokerRefusal
) -> None:
    product = Product(httpx.Response(200, json=answer([ROW])))
    with pytest.raises(BrokerRefusedError) as raised:
        await scripted(tmp_path, product).query("hunt", params)
    assert raised.value.code is code
    assert product.requests == []
