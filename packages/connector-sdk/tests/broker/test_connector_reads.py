"""``fetch_events`` and ``fetch_inventory`` by role (CN-013's contract change): a source
reads its source block, a connector its connector block (an action product's own events
and inventory, at the connector's base path), ``both`` the source block first. So
``defender-office``, a source at ``/o365/...`` and an action product at ``/mdo/api``, is
one definition registered once per role."""

from datetime import UTC, datetime

import httpx
import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    DeclarativeConnector,
)
from vibesoar_connector_sdk.plan import (
    CompiledDefinition,
    EventsPlan,
    InventoryPlan,
    RecordMapping,
    RecordTarget,
    SourcePlan,
)
from vibesoar_contracts.connector_content import ConnectorRole

from .conftest import (
    ENTITY_FIELDS,
    EVENT_RECORD,
    MDE_BASE,
    XDR_BASE,
    Product,
    alerts_request,
    broker,
    endpoint_definition,
    tpl,
)

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
ENTITY_RECORD = RecordMapping(target=RecordTarget.INVENTORY_ITEM, fields=ENTITY_FIELDS)


def both_blocks() -> CompiledDefinition:
    """``defender-endpoint`` with its own events and inventory, plus a source block at
    another base path (the shape of ``defender-office``)."""
    machines = alerts_request(
        name="machines", path=tpl("/machines"), query={"top": tpl("{{ page.size }}")}
    )
    feed = alerts_request(name="feed", path=tpl("/feed"))
    definition = endpoint_definition(
        extra={"alerts": alerts_request(), "machines": machines, "feed": feed}
    )
    plan = definition.connector
    assert plan is not None
    return definition.model_copy(
        update={
            "connector": plan.model_copy(
                update={
                    "events": EventsPlan(request="alerts", record=EVENT_RECORD),
                    "inventory": InventoryPlan(request="machines", record=ENTITY_RECORD),
                }
            ),
            "source": SourcePlan(
                base_path=XDR_BASE,
                health="health",
                events=EventsPlan(request="feed", record=EVENT_RECORD),
            ),
        }
    )


def reader(
    definition: CompiledDefinition,
    provider: DevFileSecretsProvider,
    product: Product,
    role: ConnectorRole | None,
) -> DeclarativeConnector:
    proven = frozenset({"query", "action"})
    return DeclarativeConnector(
        definition, broker(definition, provider, product, proven=proven), role=role
    )


def empty() -> httpx.Response:
    return httpx.Response(200, json={"value": []})


@pytest.mark.parametrize(
    ("role", "events_path", "inventory_path"),
    [
        (ConnectorRole.CONNECTOR, f"{MDE_BASE}/alerts_v2", f"{MDE_BASE}/machines"),
        (ConnectorRole.SOURCE, f"{XDR_BASE}/feed", None),
        pytest.param(
            None, f"{XDR_BASE}/feed", f"{MDE_BASE}/machines", id="both-the-source-block-first"
        ),
    ],
)
async def test_each_role_reads_its_own_block(
    provider: DevFileSecretsProvider,
    role: ConnectorRole | None,
    events_path: str,
    inventory_path: str | None,
) -> None:
    product = Product(empty())
    connector = reader(both_blocks(), provider, product, role)
    assert await connector.fetch_events(AT) == []
    assert product.requests[-1].url.path == events_path
    if inventory_path is None:
        with pytest.raises(BrokerRefusedError) as caught:
            await connector.fetch_inventory()
        assert caught.value.code is BrokerRefusal.NOT_OFFERED
    else:
        assert await connector.fetch_inventory() == []
        assert product.requests[-1].url.path == inventory_path


async def test_a_connector_without_its_own_reads_offers_none(
    provider: DevFileSecretsProvider,
) -> None:
    product = Product(empty())
    connector = reader(endpoint_definition(), provider, product, ConnectorRole.CONNECTOR)
    for call in (connector.fetch_events(AT), connector.fetch_inventory()):
        with pytest.raises(BrokerRefusedError) as caught:
            await call
        assert caught.value.code is BrokerRefusal.NOT_OFFERED
    assert product.requests == []


def test_a_connector_read_needs_an_envelope(provider: DevFileSecretsProvider) -> None:
    definition = both_blocks()
    plan = definition.connector
    assert plan is not None
    broken = definition.model_copy(
        update={
            "connector": plan.model_copy(
                update={"events": EventsPlan(request="health", record=EVENT_RECORD)}
            )
        }
    )
    with pytest.raises(BrokerRefusedError) as caught:
        reader(broken, provider, Product(), ConnectorRole.CONNECTOR)
    assert caught.value.code is BrokerRefusal.DEFINITION_UNSUPPORTED


def test_a_connector_read_names_a_declared_request() -> None:
    definition = endpoint_definition()
    plan = definition.connector
    assert plan is not None
    data = definition.model_dump(by_alias=True)
    data["connector"] = {
        **plan.model_dump(by_alias=True),
        "events": EventsPlan(request="nowhere", record=EVENT_RECORD).model_dump(by_alias=True),
    }
    with pytest.raises(ValidationError, match="every request a block names is declared"):
        CompiledDefinition.model_validate(data)
