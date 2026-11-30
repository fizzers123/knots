"""The mock world's TAXII 2.1 servers in process, read through the ``taxii-cti``
definition and refined by its Silver notebook (AN-032).

- :class:`World`: the TAXII mock (``vibesoar_connectors_mock.taxii``) behind an
  ``httpx`` transport, with a clock the test moves, one synthetic reader secret and a
  recording of every request (method, path, query, header names);
- :func:`definition`: ``connectors/taxii-cti/connector.yaml`` compiled, for the standard
  server as it ships or for the OpenCTI-like one as a bank would point it there (its API
  root and collection, a new version of the definition);
- :meth:`World.read`: one ``feed`` read through ``DeclarativeConnector`` and the broker,
  sealed as the broker seals (``Sealer``) when asked;
- :func:`silver`: the Silver notebook run on those objects (``knots.testing.Flow``), its
  rows as ``CtiIndicatorRecord`` and ``CtiReportRecord``.

Synthetic data only: the mock's fictional content, documentation addresses, ``.example``
domains, a synthetic secret.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal

import httpx
from knots import SealedItem
from knots.testing import Flow, FlowResult, sealed_item

from vibesoar_connector_sdk import ConnectorEvent, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
    Sealer,
)
from vibesoar_connector_sdk.content import compile_definition
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock import taxii
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.silver import CtiIndicatorRecord, CtiReportRecord

ROOT: Final = Path(__file__).resolve().parents[4]
DEFINITION: Final = ROOT / "connectors" / "taxii-cti" / "connector.yaml"
SILVER: Final = ROOT / "capabilities" / "detection" / "silver" / "silver-taxii-cti.ipynb"
BASE_URL: Final = "http://mock-world"
READER: Final = "an032-synthetic-reader-secret-0000000"
REF: Final = "taxii-cti/api-token"
START: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
SINCE: Final = datetime(2026, 1, 1, tzinfo=UTC)
STANDARD_FEED: Final = taxii.collection_id("standard", taxii.FEED_ALIAS)
OPENCTI_FEED: Final = taxii.collection_id("opencti", taxii.FEED_ALIAS)
Flavor = Literal["standard", "opencti"]


def definition(flavor: Flavor = "standard") -> CompiledDefinition:
    """The shipped definition, or the version a bank writes for an OpenCTI server."""
    text = DEFINITION.read_text(encoding="utf-8")
    if flavor == "opencti":
        text = text.replace("basePath: /taxii/api1", "basePath: /taxii/opencti/taxii2/root")
        text = text.replace(STANDARD_FEED, OPENCTI_FEED)
    return compile_definition(text.encode()).compiled


@dataclass
class World(httpx.AsyncBaseTransport):
    """The TAXII mock of one mock world, in process."""

    tmp: Path
    now: datetime = START
    requests: list[dict[str, JsonValue]] = field(default_factory=list)
    case: str = ""
    sent: list[tuple[str, httpx.Request]] = field(default_factory=list)
    """Every request with the case it was sent for (the golden wire log)."""
    service: taxii.TaxiiService = field(init=False)

    def __post_init__(self) -> None:
        async def secret_of(tenant: str, credential: str) -> str | None:
            ok = tenant == "prod" and credential == taxii.READER_CREDENTIAL
            return READER if ok else None

        self.service = taxii.TaxiiService(secret_of, clock=lambda: self.now)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.sent.append((self.case, request))
        self.requests.append(
            {
                "method": request.method,
                "path": request.url.path,
                "query": [list(pair) for pair in request.url.params.multi_items()],
                "headers": sorted(name.lower() for name in request.headers),
            }
        )
        answer = await self.service.handle(
            request.method,
            request.url.path,
            dict(request.headers),
            request.content,
            query=request.url.params.multi_items(),
        )
        headers = {**answer.headers, "Content-Type": answer.media_type}
        return httpx.Response(answer.status, content=answer.content(), headers=headers)

    def connector(
        self, flavor: Flavor = "standard", *, secret: str = READER, sealer: Sealer | None = None
    ) -> DeclarativeConnector:
        path = self.tmp / f"secrets-{len(self.requests)}.json"
        path.write_text(json.dumps({REF: secret}))
        provider = DevFileSecretsProvider(path)
        compiled = definition(flavor)
        instance = ConnectorInstance(
            connector_id="taxii-cti",
            base_url=BASE_URL,
            attributes={"tenant": "prod"},
            secret_refs={"api-token": REF},
        )
        transport = HttpTransport(
            BASE_URL,
            provider,
            service="mock-world",
            policy=HttpPolicy(max_retries=0),
            transport=self,
            egress=EgressPolicy(["mock-world"]),
        )
        broker = RequestBroker(instance, compiled, provider, transport)
        return DeclarativeConnector(compiled, broker, sealer=sealer)

    async def read(
        self, flavor: Flavor = "standard", *, since: datetime = SINCE
    ) -> list[ConnectorEvent]:
        """One ``feed`` read from ``since`` (the intake's events read)."""
        return list(await self.connector(flavor).fetch_events(since=since))


def items_of(events: Sequence[ConnectorEvent]) -> list[SealedItem]:
    """The events as the broker seals them for the Silver notebook."""
    return [
        sealed_item(
            event.payload,
            request="feed",
            record={"id": event.id, "kind": event.kind, "payload": event.payload},
            source="taxii-cti",
        )
        for event in events
    ]


@dataclass(frozen=True)
class Refined:
    result: FlowResult
    indicators: list[CtiIndicatorRecord]
    reports: list[CtiReportRecord]


def silver(events: Sequence[ConnectorEvent], flavor: Flavor = "standard") -> Refined:
    """The Silver notebook on one read's objects, with the instance's read collection."""
    parameters: dict[str, object] = {
        "collection_id": OPENCTI_FEED if flavor == "opencti" else STANDARD_FEED,
        "instance_id": "cti-opencti" if flavor == "opencti" else "cti-mock",
    }
    result = Flow.load(SILVER).run(
        parameters=parameters, inputs={"bronze.taxii-cti": items_of(events)}
    )
    return Refined(
        result,
        [CtiIndicatorRecord.model_validate(r) for r in result.records("silver.cti_indicators")],
        [CtiReportRecord.model_validate(r) for r in result.records("silver.cti_reports")],
    )
