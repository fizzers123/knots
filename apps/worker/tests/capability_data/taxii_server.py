"""AN-062: the mock world's TAXII 2.1 server in process, read by the shipped Bronze
notebook of ``taxii-cti`` through the worker's own port (``connectors.notebooks.SealingPort``)
and broker, for the cursor tests.

- :class:`TaxiiWorld`: the standard server of ``vibesoar_connectors_mock.taxii`` behind an
  ``httpx`` transport, with the server's clock (:attr:`TaxiiWorld.now`), one synthetic
  reader secret and the ``added_after`` of every request. ``header`` drops or garbles
  ``X-TAXII-Date-Added-*`` (a server that sends none, or one KNOTS cannot read);
  ``endless`` answers every page with ``more`` and a new ``next`` (more pages than the
  definition's ``maxPages``);
- :func:`loaded_taxii`: the shipped ``bronze-taxii-cti`` as the worker loads it;
- :func:`taxii_port`: the port of one tick, sealing into memory.

Synthetic data only: the mock's fictional content, documentation addresses, a synthetic
secret.
"""

import hashlib
import json
import shutil
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal

import httpx
from knots.protocol import TickOperation

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import ConnectorInstance, EgressPolicy, RequestBroker
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    Sealer,
    SealReceipt,
    SealState,
)
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import taxii_time
from vibesoar_connectors_mock import taxii
from vibesoar_worker.connectors.budgets import RateBudgets
from vibesoar_worker.connectors.notebooks import (
    LoadedNotebook,
    SealingPort,
    load_baseline_notebooks,
)
from vibesoar_worker.kernels.tick import TickRequest

ROOT: Final = Path(__file__).resolve().parents[4]
BASE_URL: Final = "http://mock-world"
READER: Final = "an062-synthetic-reader-secret-00000000"
"""A synthetic reader token, never a real secret."""
REF: Final = "taxii-cti/api-token"
SERVER_START: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
AHEAD: Final = timedelta(minutes=10)
"""How far the worker's clock runs ahead of the server's in these tests."""
ADDED_LAST: Final = "x-taxii-date-added-last"
ADDED_FIRST: Final = "x-taxii-date-added-first"
GREEN: Final = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
"""The TLP 1.0 GREEN marking definition."""

Header = Literal["kept", "missing", "garbled"]


@dataclass
class MemorySink:
    """A ``SealSink`` that keeps the transport ids of what it sealed, never a payload."""

    sealed: list[str] = field(default_factory=list)

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        receipts: list[SealReceipt] = []
        now = datetime.now(UTC)
        for candidate in candidates:
            digest = hashlib.sha256(
                json.dumps(dict(candidate.payload), sort_keys=True).encode()
            ).hexdigest()
            key = candidate.transport_id or f"sha256:{digest}"
            item_id = uuid.uuid5(uuid.NAMESPACE_URL, f"{context.source_id}:{key}")
            state = SealState.REJECTED if candidate.reject is not None else SealState.STORED
            receipts.append(SealReceipt(item_id, now, digest, candidate.size, state))
            self.sealed.append(key)
        return receipts


@dataclass
class TaxiiWorld(httpx.AsyncBaseTransport):
    """The standard TAXII server of tenant ``prod``, in process."""

    now: datetime = SERVER_START
    header: Header = "kept"
    endless: bool = False
    added_after: list[str | None] = field(default_factory=list)
    """The ``added_after`` of every objects request, in order (``None``: none sent)."""
    service: taxii.TaxiiService = field(init=False)

    def __post_init__(self) -> None:
        async def secret_of(tenant: str, credential: str) -> str | None:
            ok = tenant == "prod" and credential == taxii.READER_CREDENTIAL
            return READER if ok else None

        self.service = taxii.TaxiiService(secret_of, clock=lambda: self.now)

    @property
    def server(self) -> taxii.Server:
        return self.service.server("prod", "standard")

    def last_added(self) -> datetime:
        return self.server.last_added

    def add_indicator(self, at: datetime, address: str) -> tuple[str, datetime]:
        """A new indicator added at the server's time ``at``: its id and time of adding."""
        object_id = f"indicator--{uuid.uuid4()}"
        moment = taxii.iso(at)
        obj: taxii.StixObject = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": object_id,
            "created": moment,
            "modified": moment,
            "name": "AN-062 synthetic C2 address",
            "pattern": f"[ipv4-addr:value = '{address}']",
            "pattern_type": "stix",
            "valid_from": moment,
            "object_marking_refs": [GREEN],
        }
        entry = self.server.add(self.server.feed, obj, at)
        return object_id, entry.added

    def add_late(self, at: datetime, address: str) -> tuple[str, datetime]:
        """An indicator stored with a time of adding ``at`` even when that is before the
        server's last one (a server whose clock stepped back)."""
        last = self.server.last_added
        self.server.last_added = min(last, at - timedelta(milliseconds=1))
        found = self.add_indicator(at, address)
        self.server.last_added = max(last, found[1])
        return found

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        if request.url.path.endswith("/objects/"):
            self.added_after.append(request.url.params.get("added_after"))
            if self.endless:
                return self._endless(request)
        answer = await self.service.handle(
            request.method,
            request.url.path,
            dict(request.headers),
            request.content,
            query=request.url.params.multi_items(),
        )
        headers = {**answer.headers, "Content-Type": answer.media_type}
        if self.header != "kept":
            headers = {
                k: v for k, v in headers.items() if k.lower() not in (ADDED_LAST, ADDED_FIRST)
            }
            if self.header == "garbled":
                headers["X-TAXII-Date-Added-Last"] = "yesterday"
        return httpx.Response(answer.status, content=answer.content(), headers=headers)

    def _endless(self, request: httpx.Request) -> httpx.Response:
        page = len(self.added_after)
        body = {"more": True, "next": f"an062-page-{page}", "objects": []}
        return httpx.Response(
            200,
            content=json.dumps(body).encode(),
            headers={
                "Content-Type": "application/taxii+json;version=2.1",
                "X-TAXII-Date-Added-Last": taxii_time(self.now),
            },
            request=request,
        )


def loaded_taxii(tmp_path: Path) -> LoadedNotebook:
    """The shipped ``bronze-taxii-cti`` intake notebook, loaded as the worker loads it."""
    root = tmp_path / "capabilities"
    shutil.copytree(ROOT / "capabilities" / "detection", root / "detection")
    found = load_baseline_notebooks(root)
    assert found.refused == {}
    return found.loaded["intake:taxii-cti"]


def taxii_broker(world: TaxiiWorld, loaded: LoadedNotebook, tmp_path: Path) -> RequestBroker:
    path = tmp_path / f"secrets-{uuid.uuid4().hex}.json"
    path.write_text(json.dumps({REF: READER}))
    provider = DevFileSecretsProvider(path)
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
        transport=world,
        egress=EgressPolicy(["mock-world"]),
    )
    return RequestBroker(instance, loaded.compiled, provider, transport)


def taxii_port(
    loaded: LoadedNotebook, broker: RequestBroker, request: TickRequest, sink: MemorySink
) -> SealingPort:
    """The worker's port of one tick of the intake kernel, sealing into ``sink``."""
    return SealingPort(loaded, request, broker, Sealer(sink), budgets=RateBudgets())


def events_request(since: datetime) -> TickRequest:
    return TickRequest(TickOperation.EVENTS, since=since.isoformat())
