"""Exabeam's wire log and the broker's rules for it (FT-021).

``exabeam`` is a new optional source: it is not in the golden wire log of CN-013
(``golden/wire-2026-11.jsonl`` stays frozen) nor in the lakehouse's. Its requests are
recorded here from ``DeclarativeConnector`` on ``connectors/exabeam/`` against the mock
world's Exabeam (``vibesoar_connectors_mock.exabeam``, a fixed clock, a fixed synthetic
API key secret), in the golden format, as ``golden/wire-exabeam-2026-11.jsonl``. The
intake notebook ``capabilities/ueba/bronze-exabeam.ipynb`` declares the same requests (its
compiled definition is compared with this one by ``scripts/capabilities_baseline.py
check``).

What the tests prove for the new source:

- **declared requests only**: the broker sends the token request (a JSON grant, to the
  instance's token URL only, without ``Authorization``), the declared health request and the
  declared search with exactly its declared body; an undeclared request, a query, an action
  and an inventory read are refused before anything is sent;
- **sealing**: every fetched alert is sealed (step ``intake``, keyed by ``alertId``) before
  the caller sees it, an oversize alert is sealed as metadata only and never delivered, and
  a sink that fails delivers nothing;
- **no value in the log**: header names and body hashes only, never the secret.

Rewrite the log only on purpose, and review its diff::

    cd packages/connectors-mock && uv run python -m tests.remote.test_exabeam_wire --write
"""

import asyncio
import hashlib
import importlib.util
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Final
from uuid import NAMESPACE_URL, uuid5

import httpx
import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    OAuthClient,
    RequestBroker,
)
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealedRead,
    Sealer,
    SealFailedError,
    SealReceipt,
    SealState,
)
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.models import ConnectorEvent
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock import exabeam
from vibesoar_connectors_mock.exabeam import Alert, ExabeamService, Rule
from vibesoar_contracts.connector_content import OPTIONAL_CONNECTORS, ConnectorRole
from vibesoar_contracts.layers import BronzeStep

ROOT: Final = Path(__file__).resolve().parents[4]
DEFINITION: Final = ROOT / "connectors" / exabeam.EXABEAM_ID
GOLDEN: Final = Path(__file__).resolve().parent / "golden" / "wire-exabeam-2026-11.jsonl"
FROZEN: Final = Path(__file__).resolve().parent / "golden" / "wire-2026-11.jsonl"
BASE_URL: Final = "http://mock-world"
USER_AGENT: Final = "KNOTS-mock-world-client/1"
NOW: Final = datetime(2026, 10, 29, 14, 12, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=7)
SECRET: Final = "ft021-synthetic-exabeam-api-key-secret-0000"  # noqa: S105 - synthetic
"""The API key's secret in the recording's dev secrets file: synthetic and fixed, so the
token request's body hash repeats (no real credential exists in the mock world)."""
CLIENT: Final = "192.0.2.10"
SEALED_AT: Final = datetime(2026, 10, 29, 14, 12, 1, tzinfo=UTC)


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "connector_baseline", ROOT / "scripts" / "connector_baseline.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["connector_baseline"] = module
    spec.loader.exec_module(module)
    return module


baseline = _script()


class Ticks:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@dataclass
class Recorder(httpx.AsyncBaseTransport):
    """Keeps every request (with its body) under the current case, then answers it from the
    mock world's Exabeam."""

    service: ExabeamService
    case: str = ""
    requests: list[tuple[str, httpx.Request]] = field(default_factory=list)
    naive: bool = False
    """Send every alert's ``creationTimestamp`` without its offset (the reference's example)."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.requests.append((self.case, request))
        answer = await self.service.handle(
            request.method,
            request.url.path,
            dict(request.headers),
            request.content,
            client=CLIENT,
            query=dict(request.url.params),
        )
        body = answer.body
        rows = body.get("rows") if isinstance(body, dict) else None
        if self.naive and isinstance(rows, list):
            for row in rows:
                if isinstance(row, dict):
                    row["creationTimestamp"] = str(row["creationTimestamp"]).removesuffix("Z")
        return httpx.Response(answer.status, json=body, headers=dict(answer.headers))


@dataclass
class MemorySink:
    """Confirms every candidate (or fails), keeping what it was given."""

    fail: bool = False
    calls: list[tuple[SealContext, tuple[SealCandidate, ...]]] = field(default_factory=list)

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        await asyncio.sleep(0)
        if self.fail:
            raise ConnectionError("bronze unavailable")
        self.calls.append((context, tuple(candidates)))
        return [_receipt(context, c) for c in candidates]


def _receipt(context: SealContext, candidate: SealCandidate) -> SealReceipt:
    sha = hashlib.sha256(repr(sorted(candidate.payload.items())).encode()).hexdigest()
    key = candidate.transport_id or f"sha256:{sha}"
    return SealReceipt(
        item_id=uuid5(NAMESPACE_URL, f"{context.source_id}\n{key}"),
        received_at=SEALED_AT,
        sha256=sha,
        size=candidate.size,
        state=SealState.REJECTED if candidate.reject is not None else SealState.STORED,
    )


def compiled() -> CompiledDefinition:
    found: CompiledDefinition = read_directory(DEFINITION).compile().compiled
    return found


@dataclass
class Rig:
    recorder: Recorder
    connector: DeclarativeConnector
    broker: RequestBroker
    sink: MemorySink


def rig(tmp_path: Path, *, sink: MemorySink | None = None) -> Rig:
    path = tmp_path / "dev-secrets.json"
    path.write_text(json.dumps({exabeam.SECRET_REF: SECRET}), encoding="utf-8")
    secrets = DevFileSecretsProvider(path)

    async def secret_of(tenant: str) -> str | None:
        return SECRET if tenant == "prod" else None

    service = ExabeamService(secret_of, clock=lambda: NOW, monotonic=Ticks())
    recorder = Recorder(service)
    definition = compiled()
    instance = ConnectorInstance(
        connector_id=exabeam.EXABEAM_ID,
        base_url=BASE_URL,
        attributes={"tenant": "prod"},
        secret_refs={"api-token": exabeam.SECRET_REF},
        oauth=OAuthClient(
            token_url=BASE_URL + exabeam.TOKEN_PATH,
            client_id=exabeam.CLIENT_ID,
            grant_encoding="json",
        ),
    )
    http = HttpTransport(
        BASE_URL,
        secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0, timeout_seconds=30),
        transport=recorder,
        user_agent=USER_AGENT,
        egress=EgressPolicy(["mock-world"]),
    )
    broker = RequestBroker(
        instance,
        definition,
        secrets,
        http,
        proven=frozenset({"search_alerts"}),
        token_transport=recorder,
    )
    sink = sink if sink is not None else MemorySink()
    connector = DeclarativeConnector(
        definition, broker, role=ConnectorRole.CONNECTOR, sealer=Sealer(sink, connector_version=1)
    )
    return Rig(recorder, connector, broker, sink)


async def record(tmp_path: Path) -> list[tuple[str, httpx.Request]]:
    """Every case once: health, the intake read from a cursor, and one past every alert."""
    found = rig(tmp_path)
    at = f"{exabeam.EXABEAM_ID}/connector"
    found.recorder.case = f"{at}/health"
    await found.connector.health()
    found.recorder.case = f"{at}/fetch_events"
    await found.connector.fetch_events_sealed(SINCE)
    found.recorder.case = f"{at}/fetch_events/past-every-alert"
    await found.connector.fetch_events_sealed(NOW)
    return found.recorder.requests


def log_of(requests: list[tuple[str, httpx.Request]]) -> str:
    text: str = baseline.wire_log([baseline.wire_entry(case, r) for case, r in requests])
    return text


async def test_the_recording_is_its_golden_log(tmp_path: Path) -> None:
    golden = GOLDEN.read_text(encoding="utf-8")
    recorded = log_of(await record(tmp_path))
    assert baseline.log_mismatches(golden, recorded) == []
    assert recorded == golden


def test_the_log_holds_no_value_and_leaves_the_frozen_logs_alone() -> None:
    """Header names and body hashes only; the token request carries no ``Authorization``
    (the API key authenticates in its JSON body), every other request does. No Exabeam
    request is in CN-013's frozen log. The four lines are one token, the health and two
    searches on the cached token."""
    lines = GOLDEN.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    for line in lines:
        entry = json.loads(line)
        assert set(entry) == {"bodySha256", "case", "headers", "method", "path", "query"}
        assert str(entry["case"]).startswith(f"{exabeam.EXABEAM_ID}/connector/")
        token = entry["path"] == exabeam.TOKEN_PATH
        assert ("authorization" in entry["headers"]) is not token
        assert SECRET not in line
    assert "/exabeam/" not in FROZEN.read_text(encoding="utf-8")
    assert exabeam.EXABEAM_ID in OPTIONAL_CONNECTORS


async def test_the_broker_sends_the_declared_requests_and_bodies_only(tmp_path: Path) -> None:
    requests = [r for _, r in await record(tmp_path)]
    assert [(r.method, r.url.path) for r in requests] == [
        ("POST", exabeam.TOKEN_PATH),
        ("GET", exabeam.HEALTH_PATH),
        ("POST", exabeam.SEARCH_ALERTS_PATH),
        ("POST", exabeam.SEARCH_ALERTS_PATH),
    ]
    token, _, search, _ = requests
    assert token.headers["content-type"] == "application/json"
    assert sorted(json.loads(token.content)) == ["client_id", "client_secret", "grant_type"]
    body = json.loads(search.content)
    assert body == {
        "filter": 'groupedbyKey:"User"',
        "fields": [
            "alertId",
            "alertName",
            "creationTimestamp",
            "priority",
            "riskScore",
            "users",
            "groupedbyKey",
            "groupedbyValue",
            "useCases",
            "mitres",
            "rules",
        ],
        "startTime": SINCE.isoformat(),
        "endTime": "2099-12-31T23:59:59Z",
        "limit": 500,
        "orderBy": ["creationTimestamp ASC"],
    }
    assert search.headers["x-mock-world-tenant"] == "prod"


async def test_anything_undeclared_is_refused_before_sending(tmp_path: Path) -> None:
    found = rig(tmp_path)
    with pytest.raises(BrokerRefusedError) as caught:
        await found.broker.reader().send("alerts", Inputs(), base_path="/exabeam")
    assert caught.value.code is BrokerRefusal.UNKNOWN_REQUEST
    for call in (
        found.connector.fetch_inventory(),
        found.connector.query("ueba_score", {"userId": "jmeier"}),
    ):
        with pytest.raises(BrokerRefusedError) as refused:
            await call
        assert refused.value.code is BrokerRefusal.NOT_OFFERED
    assert found.recorder.requests == []
    description = await found.connector.describe()
    assert (description.actions, description.query_kinds) == ([], [])


async def test_every_alert_is_sealed_before_the_caller_sees_it(tmp_path: Path) -> None:
    found = rig(tmp_path)
    read: SealedRead[list[ConnectorEvent]] = await found.connector.fetch_events_sealed(SINCE)
    [(context, candidates)] = found.sink.calls
    assert (context.source_id, context.request_name, context.step) == (
        exabeam.EXABEAM_ID,
        "search_alerts",
        BronzeStep.INTAKE,
    )
    alerts = sorted(exabeam.seed_alerts(NOW), key=lambda a: a.created_at)
    users = [a.alert_id for a in alerts if a.grouped_by[0] == "User"]
    assert [c.transport_id for c in candidates] == users
    assert {c.event_kind for c in candidates} == {"exabeam.alert"}
    assert [e.id for e in read.value] == users
    assert len(read.sealed.delivered()) == 3
    assert read.sealed.newest() == max(a.created_at for a in alerts if a.alert_id in users)


async def test_an_oversize_alert_is_sealed_as_metadata_and_never_delivered(
    tmp_path: Path,
) -> None:
    found = rig(tmp_path)
    tenant = found.recorder.service.tenant("prod")
    huge = Alert(
        key="oversize",
        name="Multiple Anomalies",
        description="synthetic",
        created_at=NOW - timedelta(hours=1),
        priority="LOW",
        grouped_by=("User", "avogel"),
        users=("avogel",),
        rules=tuple(Rule(f"R-{n}", "Synthetic rule", "x" * 1000, 0) for n in range(70)),
    )
    tenant.alerts = (*tenant.alerts, huge)
    read = await found.connector.fetch_events_sealed(SINCE)
    assert read.sealed.rejects() == {"oversize": 1}
    assert huge.alert_id not in {e.id for e in read.value}
    assert len(read.value) == 3


async def test_a_sink_that_fails_delivers_nothing(tmp_path: Path) -> None:
    found = rig(tmp_path, sink=MemorySink(fail=True))
    with pytest.raises(SealFailedError):
        await found.connector.fetch_events_sealed(SINCE)


async def test_a_naive_alert_time_is_a_transport_reject(tmp_path: Path) -> None:
    """The reference's one alert example has no offset; the schema says ``date-time``. An
    alert without one is sealed as a ``transport_schema`` reject and never delivered."""
    found = rig(tmp_path)
    found.recorder.naive = True
    read = await found.connector.fetch_events_sealed(SINCE)
    assert read.sealed.rejects() == {"transport_schema": 3}
    assert read.value == []


def write_golden() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        requests = asyncio.run(record(Path(directory)))
    GOLDEN.write_text(log_of(requests), encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:] == ["--write"]:
        write_golden()
