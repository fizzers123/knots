"""The equivalence proof of the baseline definitions (CN-013, ADR 0018).

Every call the remote suite makes is sent twice: through today's ``RemoteConnector`` and
through ``DeclarativeConnector`` on the committed definition ``connectors/<id>/``. A
recording transport keeps every request. The two recordings must be equal **byte for
byte** (method, raw path with the query in its order, every header with its value, the
body), the two answers must be equal, and the code's recording, projected to the golden
wire log's format, must equal ``golden/wire-2026-11.jsonl`` byte for byte.

The cases:

- **the mock world** (``apps/mockworld`` in process, ``httpx.ASGITransport``): for each of
  the 17 definitions and each of its roles, ``describe``, ``health``, ``fetch_events`` and
  ``fetch_inventory`` (at today's page size, and at 7 so the mock world's next links are
  followed), every query kind with its example params, and every action with its example
  params, dry and real (``vibesoar_connectors_mock.examples``). Each implementation gets
  its own world with a fixed clock, so both see the same state;
- **the cases of** ``test_clients.py`` against a scripted product: the tenant, the token
  and the paging parameters, the next-link checks, the validation of every answer, the
  action body with its key and dry-run flag, plus retries (a read and an action with a key
  are retried once after a 503).

**Differences** (``KNOWN_DIFFERENCES``): where the content implementation refuses
**before sending** what today's client sends and the product refuses. They are listed one
by one, and a test proves that each is exactly that: the code sends, the content sends
nothing and raises ``params_refused`` (or ``input_refused``), and nothing else differs.

Rewrite the golden log only on purpose, and review its diff::

    uv run python packages/connectors-mock/tests/remote/test_content_equivalence.py --write
"""

import asyncio
import hashlib
import importlib.util
import ipaddress
import json
import re
import sys
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Final, Literal

import httpx
import pytest
from pydantic import BaseModel

from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ConnectorError,
    DevFileSecretsProvider,
    InvalidConnectorResponseError,
    NoParams,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.content import load_yaml, read_directory, run_guardrails
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.kinds.vuln import StartScanParams
from vibesoar_connector_sdk.plan import CompiledDefinition, DryRunMode, Limits
from vibesoar_connectors_mock import ScenarioEngine, build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS, EXAMPLE_QUERIES
from vibesoar_connectors_mock.remote.wire import (
    EVENT_ANNOTATION,
    MAX_PAGE_SIZE,
    PROD_TENANT,
    TENANT_HEADER,
    ProductProfile,
    connector_profile,
    source_profile,
    token_ref,
)
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import CODE_CONNECTORS, OPTIONAL_CONNECTORS, ConnectorRole
from vibesoar_contracts.enums import ConnectorImplementation
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds

from .reference_client import MAX_PAGES, RemoteConnector, world_transport

ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"
GOLDEN: Final = Path(__file__).resolve().parent / "golden" / "wire-2026-11.jsonl"
BASE_URL: Final = "http://mock-world"
USER_AGENT: Final = "KNOTS-mock-world-client/1"
"""``world_transport``'s user agent: the content side uses the same transport settings."""
EGRESS: Final = EgressPolicy(["mock-world"])
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=3)
SMALL_PAGE: Final = 7
SOURCE_EVENTS: Final = 9
"""Events planted per signal source: two pages at ``SMALL_PAGE``."""

Impl = Literal["code", "content"]
Role = Literal["connector", "source"]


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
BASELINE_IDS: Final[tuple[str, ...]] = tuple(baseline.BASELINE_IDS)


def _clock() -> datetime:
    return NOW


@dataclass
class Recorder(httpx.AsyncBaseTransport):
    """Keeps every request (with its body) under the current case, then forwards it."""

    inner: httpx.AsyncBaseTransport
    case: str = ""
    requests: list[tuple[str, httpx.Request]] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()
        self.requests.append((self.case, request))
        return await self.inner.handle_async_request(request)


def compiled_baseline(connector_id: str) -> CompiledDefinition:
    return read_directory(CONNECTORS / connector_id).compile().compiled


def profile_of(connector_id: str, role: Role) -> ProductProfile:
    return connector_profile(connector_id) if role == "connector" else source_profile(connector_id)


def roles_of(connector_id: str) -> list[Role]:
    compiled = compiled_baseline(connector_id)
    roles: list[Role] = []
    if compiled.source is not None:
        roles.append("source")
    if compiled.connector is not None:
        roles.append("connector")
    return roles


def proven_requests(compiled: CompiledDefinition) -> frozenset[str]:
    """CG7, K6: the baseline's ``POST /query/{kind}`` and its native dry runs. The proof is
    CN-022's; CN-014's loader passes the same names."""
    native = {
        implementation.request_names()[0]
        for implementation in (compiled.connector.actions.values() if compiled.connector else ())
        if implementation.dry_run_mode is DryRunMode.NATIVE
    }
    return frozenset({*compiled.non_get_reads(), *native})


def instance(connector_id: str, tenant: str = PROD_TENANT) -> ConnectorInstance:
    """Today's single mock world instance (K9, CN-014's resolver)."""
    return ConnectorInstance(
        connector_id=connector_id,
        base_url=BASE_URL,
        attributes={"tenant": tenant},
        secret_refs={"api-token": token_ref(connector_id)},
    )


async def _no_sleep(_seconds: float) -> None:
    return None


def build(
    impl: Impl,
    connector_id: str,
    role: Role,
    inner: httpx.AsyncBaseTransport,
    provider: DevFileSecretsProvider,
    *,
    page_size: int = MAX_PAGE_SIZE,
    retries: int = 0,
) -> Connector:
    """One implementation of a connector over ``inner``.

    The code one gets ``world_transport(BASE_URL, provider, policy=policy, transport=inner)``
    with a retry that does not wait: the same service name, user agent and no egress guard.
    The content one takes ``page_size`` as a limit, as ``RemoteConnector(page_size=...)``
    does."""
    policy = HttpPolicy(max_retries=retries, timeout_seconds=30)
    if impl == "code":
        transport = HttpTransport(
            BASE_URL,
            provider,
            service="mock-world",
            policy=policy,
            transport=inner,
            user_agent=USER_AGENT,
            sleep=_no_sleep,
        )
        return RemoteConnector(profile_of(connector_id, role), transport, page_size=page_size)
    compiled = compiled_baseline(connector_id)
    if page_size != compiled.limits.page_size:
        compiled = compiled.model_copy(
            update={"limits": Limits(page_size=page_size, max_pages=compiled.limits.max_pages)}
        )
    http = HttpTransport(
        BASE_URL,
        provider,
        service="mock-world",
        policy=policy,
        transport=inner,
        user_agent=USER_AGENT,
        egress=EGRESS,
        sleep=_no_sleep,
    )
    broker = RequestBroker(
        instance(connector_id), compiled, provider, http, proven=proven_requests(compiled)
    )
    return DeclarativeConnector(compiled, broker, role=ConnectorRole(role))


def outcome(value: object) -> JsonValue:
    """An answer as JSON, or an error as its family and message. An ``ActionSpec`` carries
    its params model, which is named, not dumped."""
    if isinstance(value, ConnectorError):
        return {"error": type(value).__name__, "message": str(value)}
    if isinstance(value, list):
        return [outcome(item) for item in value]
    if isinstance(value, ConnectorDescription):
        facts: dict[str, JsonValue] = value.model_dump(
            mode="json", exclude={"actions": {"__all__": {"params_model"}}}
        )
        facts["paramsModels"] = [spec.params_model.__name__ for spec in value.actions]
        return facts
    assert isinstance(value, BaseModel), type(value)
    dumped: JsonValue = json.loads(value.model_dump_json())
    return dumped


async def attempt(call: Awaitable[object]) -> JsonValue:
    try:
        return outcome(await call)
    except ConnectorError as error:
        return outcome(error)


def full_request(request: httpx.Request) -> tuple[str, bytes, tuple[tuple[str, str], ...], bytes]:
    """Everything a request carries: method, raw path and query, headers with values, body."""
    return (
        request.method,
        request.url.raw_path,
        tuple((k.lower(), v) for k, v in request.headers.multi_items()),
        request.content,
    )


Call = Callable[[Connector], Awaitable[object]]


@dataclass(frozen=True)
class Case:
    name: str
    connector_id: str
    role: Role
    call: Call
    page_size: int = MAX_PAGE_SIZE


def _events(since: datetime) -> Call:
    async def call(connector: Connector) -> object:
        return await connector.fetch_events(since)

    return call


async def _inventory(connector: Connector) -> object:
    return await connector.fetch_inventory()


async def _health(connector: Connector) -> object:
    return await connector.health()


async def _describe(connector: Connector) -> object:
    return await connector.describe()


def _query(kind: str, params: dict[str, JsonValue]) -> Call:
    async def call(connector: Connector) -> object:
        return await connector.query(kind, params)

    return call


def _execute(action_id: str, params: ActionParams, *, dry_run: bool, key: str) -> Call:
    async def call(connector: Connector) -> object:
        return await connector.execute(action_id, params, dry_run=dry_run, idempotency_key=key)

    return call


def action_params(action_id: str) -> ActionParams:
    return action_kind(action_id).params_model.model_validate(EXAMPLE_ACTION_PARAMS[action_id])


def world_cases() -> list[Case]:
    """Reads first, then every action in the examples' order (they are valid in it).
    ``pam.*`` and ``pim.*`` have no owner here: tier 0, code connectors (K3)."""
    cases: list[Case] = []
    for connector_id in BASELINE_IDS:
        for role in roles_of(connector_id):
            at = f"{connector_id}/{role}"
            cases += [
                Case(f"{at}/describe", connector_id, role, _describe),
                Case(f"{at}/health", connector_id, role, _health),
                Case(f"{at}/fetch_events", connector_id, role, _events(SINCE)),
                Case(f"{at}/fetch_inventory", connector_id, role, _inventory),
                Case(f"{at}/fetch_events/page-7", connector_id, role, _events(SINCE), SMALL_PAGE),
                Case(f"{at}/fetch_inventory/page-7", connector_id, role, _inventory, SMALL_PAGE),
            ]
    for (connector_id, kind), params in EXAMPLE_QUERIES.items():
        if connector_id not in CODE_CONNECTORS:
            name = f"{connector_id}/connector/query/{kind}"
            cases.append(Case(name, connector_id, "connector", _query(kind, params)))
    owners = {
        spec_id: connector_id
        for connector_id in BASELINE_IDS
        for spec_id in (compiled_baseline(connector_id).connector or _NO_PLAN).actions
    }
    for action_id in EXAMPLE_ACTION_PARAMS:
        if action_id not in owners:
            continue
        for dry_run in (True, False):
            mode = "dry" if dry_run else "run"
            call = _execute(
                action_id,
                action_params(action_id),
                dry_run=dry_run,
                key=f"cn013-{action_id}-{mode}",
            )
            name = f"{owners[action_id]}/connector/execute/{action_id}/{mode}"
            cases.append(Case(name, owners[action_id], "connector", call))
    return cases


class _NoPlan:
    actions: dict[str, object] = {}  # noqa: RUF012 - read only


_NO_PLAN: Final = _NoPlan()


async def serve_world(provider: DevFileSecretsProvider) -> httpx.ASGITransport:
    """A fresh mock world with a fixed clock: SEC-INC-48213 replayed into the products, and
    ``SOURCE_EVENTS`` events planted into every signal source."""
    suite = build_suite(now=_clock)
    await ScenarioEngine(suite, now=_clock).replay(SEC_INC_48213)
    sources = build_sources(now=_clock, generate=False, scheduled_outages=False)
    for source in sources.all():
        for number in range(SOURCE_EVENTS):
            source.emit(
                f"{source.connector_id}-cn013-{number:02d}",
                "alert",
                SINCE + timedelta(minutes=number + 1),
                [],
                {"number": number, "title": "CN-013 synthetic alert"},
            )
    world = World(PROD_TENANT, suite, sources, "demo", "off")
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(Path("/nonexistent/mock-world-admin.json")),
        worlds=Worlds(world),
        load_planters=False,
    )
    return httpx.ASGITransport(app=app)


@dataclass
class Run:
    outcomes: dict[str, JsonValue]
    requests: list[tuple[str, httpx.Request]]


async def run_world(impl: Impl, provider: DevFileSecretsProvider) -> Run:
    recorder = Recorder(await serve_world(provider))
    outcomes: dict[str, JsonValue] = {}
    for case in world_cases():
        recorder.case = case.name
        connector = build(
            impl, case.connector_id, case.role, recorder, provider, page_size=case.page_size
        )
        outcomes[case.name] = await attempt(case.call(connector))
    return Run(outcomes, recorder.requests)


Answer = httpx.Response | Callable[[httpx.Request], httpx.Response]


class Scripted(httpx.AsyncBaseTransport):
    """A scripted product: answers in order (the last one repeats)."""

    def __init__(self, *answers: Answer) -> None:
        self.answers = list(answers) or [httpx.Response(200, json={})]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        response = answer(request) if callable(answer) else answer
        return httpx.Response(
            response.status_code, headers=response.headers, content=response.content
        )


@dataclass(frozen=True)
class ScriptedCase:
    name: str
    connector_id: str
    role: Role
    call: Call
    answers: Callable[[], list[Answer]]
    retries: int = 0


def _odata(records: list[JsonValue], link: str | None = None, **extra: JsonValue) -> Answer:
    body: dict[str, JsonValue] = {"value": records, **extra}
    if link is not None:
        body["@odata.nextLink"] = link
    return httpx.Response(200, json=body)


def _event(number: int) -> JsonValue:
    return {
        "title": "synthetic",
        EVENT_ANNOTATION: {
            "id": f"e-{number}",
            "kind": "alert",
            "occurredAt": NOW.isoformat(),
            "entityIds": ["device:laptop-zh-0001"],
        },
    }


def _answers(*answers: Answer) -> Callable[[], list[Answer]]:
    return lambda: list(answers)


def scripted_cases() -> list[ScriptedCase]:
    mde = "defender-endpoint"
    link = "/mde/api/alerts?since=x&skip=1&top=500"
    busy = httpx.Response(503, json={"error": {"code": "busy", "message": "later"}})
    scan = StartScanParams(device_ids=["device:laptop-zh-0412"])
    done = httpx.Response(200, json={"dryRun": True, "targets": [], "data": {}})
    cases = [
        ScriptedCase(
            "carry-tenant-token-paging", mde, "connector", _events(NOW), _answers(_odata([]))
        ),
        ScriptedCase(
            "two-pages",
            mde,
            "connector",
            _events(NOW),
            _answers(_odata([_event(1)], link), _odata([_event(2)])),
        ),
    ]
    for number, bad in enumerate(
        (
            "http://evil.example/mde/api/alerts?skip=1",
            "/mde/api/machines?skip=1",
            "/mde/api/alerts?skip=1&token=x",
        )
    ):
        cases.append(
            ScriptedCase(
                f"next-link-refused-{number}",
                mde,
                "connector",
                _events(NOW),
                _answers(_odata([], bad)),
            )
        )
    for number, body in enumerate(
        (
            {"results": []},
            {"value": [1, 2]},
            {"value": [{"no": "annotation"}]},
            {"value": [{EVENT_ANNOTATION: {"id": "x"}}]},
        )
    ):
        answer = httpx.Response(200, json=body)
        cases.append(
            ScriptedCase(
                f"answer-invalid-{number}", mde, "connector", _events(NOW), _answers(answer)
            )
        )
    cases += [
        ScriptedCase(
            "health-invalid",
            mde,
            "connector",
            _health,
            _answers(httpx.Response(200, json={"state": "fine"})),
        ),
        ScriptedCase(
            "truncated-invalid",
            mde,
            "connector",
            _query("device", {"deviceId": "device:laptop-zh-0412"}),
            _answers(httpx.Response(200, json={"value": [], "@knots.truncated": 1})),
        ),
        ScriptedCase(
            "action-key-model-dry-run",
            "tenable",
            "connector",
            _execute("vuln.start_scan", scan, dry_run=True, key="k"),
            _answers(done),
        ),
        ScriptedCase(
            "action-real",
            "tenable",
            "connector",
            _execute("vuln.start_scan", scan, dry_run=False, key="k2"),
            _answers(httpx.Response(200, json={"dryRun": False, "targets": [], "data": {}})),
        ),
        ScriptedCase(
            "health-retried",
            mde,
            "connector",
            _health,
            _answers(busy, httpx.Response(200, json={"state": "ok"})),
            retries=1,
        ),
        ScriptedCase(
            "query-retried",
            mde,
            "connector",
            _query("indicators", {}),
            _answers(busy, _odata([])),
            retries=1,
        ),
        ScriptedCase(
            "action-with-key-retried",
            "tenable",
            "connector",
            _execute("vuln.start_scan", scan, dry_run=False, key="k3"),
            _answers(busy, done),
            retries=1,
        ),
        ScriptedCase(
            "action-refused-by-product",
            "tenable",
            "connector",
            _execute("vuln.start_scan", scan, dry_run=True, key="k4"),
            _answers(httpx.Response(400, json={"error": {"code": "BadRequest", "message": "x"}})),
        ),
        ScriptedCase(
            "source-health",
            "defender-xdr",
            "source",
            _health,
            _answers(httpx.Response(200, json={"state": "ok", "message": "fine"})),
        ),
    ]
    return cases


async def run_scripted(impl: Impl, provider: DevFileSecretsProvider) -> Run:
    outcomes: dict[str, JsonValue] = {}
    requests: list[tuple[str, httpx.Request]] = []
    for case in scripted_cases():
        recorder = Recorder(Scripted(*case.answers()), case=f"scripted/{case.name}")
        connector = build(
            impl, case.connector_id, case.role, recorder, provider, retries=case.retries
        )
        outcomes[recorder.case] = await attempt(case.call(connector))
        requests += recorder.requests
    return Run(outcomes, requests)


def golden_log(requests: list[tuple[str, httpx.Request]]) -> str:
    entries = [baseline.wire_entry(case, request) for case, request in requests]
    log: str = baseline.wire_log(entries)
    return log


def same_errors(code: JsonValue, content: JsonValue) -> bool:
    """Answer-side refusals: both raise ``InvalidConnectorResponseError`` (the broker's
    ``BrokerResponseError`` is one); the broker's message names its code, not the field."""
    return (
        isinstance(code, dict)
        and isinstance(content, dict)
        and code.get("error") == InvalidConnectorResponseError.__name__
        and content.get("error") == "BrokerResponseError"
    )


ANSWER_SIDE_CASES: Final = frozenset(
    {
        "scripted/next-link-refused-0",
        "scripted/next-link-refused-1",
        "scripted/next-link-refused-2",
        "scripted/answer-invalid-0",
        "scripted/answer-invalid-1",
        "scripted/answer-invalid-2",
        "scripted/answer-invalid-3",
        "scripted/truncated-invalid",
    }
)
"""Invalid answers: both implementations refuse them with an
``InvalidConnectorResponseError``; the messages differ (today: ``invalid response: ...``;
the broker: its code, ``next_link_refused``, ``envelope_invalid``, ``record_invalid``)."""


def compare(code: Run, content: Run) -> list[str]:
    problems: list[str] = []
    for name, found in code.outcomes.items():
        other = content.outcomes.get(name)
        if name in ANSWER_SIDE_CASES:
            if not same_errors(found, other):
                problems.append(f"{name}: not refused alike")
        elif found != other:
            problems.append(f"{name}: answers differ")
    if len(code.requests) != len(content.requests):
        problems.append(f"request count {len(code.requests)} != {len(content.requests)}")
    for (case, sent), (other_case, other_sent) in zip(
        code.requests, content.requests, strict=False
    ):
        if case != other_case or full_request(sent) != full_request(other_sent):
            problems.append(f"{case}: the request differs")
    return problems


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    ensure_dev_secrets(path)
    return DevFileSecretsProvider(path)


async def record_all(impl: Impl, provider: DevFileSecretsProvider) -> Run:
    world = await run_world(impl, provider)
    scripted = await run_scripted(impl, provider)
    return Run({**world.outcomes, **scripted.outcomes}, world.requests + scripted.requests)


async def test_both_implementations_send_the_same_bytes_and_the_golden_log(
    provider: DevFileSecretsProvider,
) -> None:
    code = await record_all("code", provider)
    content = await record_all("content", provider)
    assert compare(code, content) == []
    code_log, content_log = golden_log(code.requests), golden_log(content.requests)
    assert code_log == content_log
    golden = GOLDEN.read_text(encoding="utf-8")
    assert baseline.log_mismatches(golden, code_log) == []
    assert code_log == golden


async def test_the_cases_cover_every_definition_operation_query_and_action(
    provider: DevFileSecretsProvider,
) -> None:
    run = await run_world("code", provider)
    sent = {case for case, _request in run.requests}
    for connector_id in BASELINE_IDS:
        compiled = compiled_baseline(connector_id)
        for role in roles_of(connector_id):
            for operation in ("health", "fetch_events", "fetch_inventory"):
                assert f"{connector_id}/{role}/{operation}" in sent
            pages = [
                c for c, _r in run.requests if c == f"{connector_id}/{role}/fetch_inventory/page-7"
            ]
            assert pages
        plan = compiled.connector
        for kind in plan.queries if plan else ():
            if (connector_id, kind) in EXAMPLE_QUERIES:
                assert f"{connector_id}/connector/query/{kind}" in sent
        for action_id in plan.actions if plan else ():
            for mode in ("dry", "run"):
                assert f"{connector_id}/connector/execute/{action_id}/{mode}" in sent
    followed = [c for c, r in run.requests if c.endswith("/page-7") and "skip=" in str(r.url)]
    assert followed, "the small pages follow the mock world's next links"
    errors = [
        name for name, value in run.outcomes.items() if isinstance(value, dict) and "error" in value
    ]
    assert errors == [], "every mock world case succeeds today"


@dataclass(frozen=True)
class Difference:
    """A call today's client sends and the product refuses, and the content implementation
    refuses before sending: a narrower guardrail, never a different byte on the wire."""

    name: str
    connector_id: str
    call: Call
    code: BrokerRefusal
    why: str


def _naive_since() -> datetime:
    return NOW.replace(tzinfo=None)


KNOWN_DIFFERENCES: Final = (
    Difference(
        "query-params-not-the-kinds-model",
        "defender-endpoint",
        _query("device", {}),
        BrokerRefusal.PARAMS_REFUSED,
        "query params are validated against the query kind's params model (CG10)",
    ),
    Difference(
        "query-params-invalid-value",
        "defender-endpoint",
        _query("device", {"deviceId": "not an entity"}),
        BrokerRefusal.PARAMS_REFUSED,
        "query params are validated against the query kind's params model (CG10)",
    ),
    Difference(
        "action-params-of-another-model",
        "tenable",
        _execute("vuln.start_scan", NoParams(), dry_run=True, key="k"),
        BrokerRefusal.PARAMS_REFUSED,
        "an action's params must be its kind's params model (test_clients.py sends NoParams)",
    ),
    Difference(
        "events-since-without-time-zone",
        "defender-endpoint",
        _events(_naive_since()),
        BrokerRefusal.INPUT_REFUSED,
        "iso8601 renders aware times only; every caller passes an aware cursor",
    ),
)


@pytest.mark.parametrize("difference", KNOWN_DIFFERENCES, ids=lambda d: d.name)
async def test_each_known_difference_is_a_refusal_before_sending(
    provider: DevFileSecretsProvider, difference: Difference
) -> None:
    """The code connector sends today, and the product says 400; the content one sends
    nothing."""
    refused = httpx.Response(400, json={"error": {"code": "BadRequest", "message": "x"}})
    code_recorder = Recorder(Scripted(refused))
    content_recorder = Recorder(Scripted(refused))
    code = build("code", difference.connector_id, "connector", code_recorder, provider)
    content = build("content", difference.connector_id, "connector", content_recorder, provider)
    with pytest.raises(PermanentConnectorError):
        await difference.call(code)
    assert len(code_recorder.requests) == 1
    with pytest.raises(BrokerRefusedError) as caught:
        await difference.call(content)
    assert caught.value.code is difference.code
    assert content_recorder.requests == []


async def test_an_absolute_next_link_on_the_same_origin_is_wider_in_the_broker(
    provider: DevFileSecretsProvider,
) -> None:
    """Today's client refuses any absolute next link; the broker follows one on the same
    origin and path (CG3, generalised ``_next``). The mock world sends relative links only
    (``vibesoar_mockworld.app._next_link``), so no request it answers changes."""
    link = f"{BASE_URL}/mde/api/alerts?since=x&skip=1&top=500"
    answers = (_odata([_event(1)], link), _odata([_event(2)]))
    code_recorder, content_recorder = Recorder(Scripted(*answers)), Recorder(Scripted(*answers))
    code = build("code", "defender-endpoint", "connector", code_recorder, provider)
    content = build("content", "defender-endpoint", "connector", content_recorder, provider)
    with pytest.raises(InvalidConnectorResponseError, match="next link"):
        await code.fetch_events(NOW)
    assert len(await content.fetch_events(NOW)) == 2
    assert (len(code_recorder.requests), len(content_recorder.requests)) == (1, 2)


async def test_a_tenant_id_is_checked_by_the_client_today_and_by_the_instance_resolver(
    provider: DevFileSecretsProvider,
) -> None:
    """Today ``RemoteConnector`` refuses an invalid tenant id. The broker sends instance
    attributes as they are (CG4 checks control characters only), so the instance resolver
    (CN-014, K9) must check the tenant with ``wire.valid_tenant``. The baseline's header
    is the tenant attribute and nothing else."""
    transport = world_transport(BASE_URL, provider)
    with pytest.raises(ValueError, match="tenant"):
        RemoteConnector(connector_profile("tenable"), transport, tenant="../prod")
    compiled = compiled_baseline("tenable")
    (header,) = compiled.headers.items()
    assert header[0] == TENANT_HEADER
    assert header[1].source() == "{{ instance.tenant }}"


def test_the_baseline_is_the_17_products_without_the_code_connectors() -> None:
    folders = sorted(p.name for p in CONNECTORS.iterdir() if p.is_dir())
    assert sorted(set(folders) - OPTIONAL_CONNECTORS) == sorted(BASELINE_IDS)
    assert len(BASELINE_IDS) == 17
    assert not set(BASELINE_IDS) & CODE_CONNECTORS
    assert [p.name for p in CONNECTORS.iterdir() if p.is_file()] == ["README.md"]


@pytest.mark.parametrize("connector_id", BASELINE_IDS)
async def test_every_definition_compiles_passes_the_guardrails_and_is_its_profile(
    connector_id: str,
) -> None:
    """The definition, plus only the synthetic scenarios and fixtures of CN-024: no script."""
    folder = read_directory(CONNECTORS / connector_id)
    content = [p for p in sorted(folder.files) if not p.startswith(("fixtures/", "scenarios/"))]
    assert content == ["connector.yaml"]
    assert all(p.endswith((".json", ".yaml")) for p in folder.files)
    compilation = folder.compile()
    assert tuple(run_guardrails(compilation.compiled)) == ()
    product = next(p for p in baseline.baseline_products() if p.connector_id == connector_id)
    expected = baseline.expected_definition(product, await baseline.descriptions(product))
    assert baseline.profile_mismatches(compilation.compiled, expected) == []
    summary = compilation.summary()
    assert summary is not None
    for implementation in (
        compilation.compiled.connector.actions.values() if compilation.compiled.connector else ()
    ):
        assert implementation.implementation is ConnectorImplementation.DECLARATIVE


async def test_the_counts_of_adr_0018_section_1() -> None:
    """17 definitions with 23 actions and 27 query kinds; ``defender-office`` has both
    blocks, every other definition one."""
    actions = queries = 0
    for connector_id in BASELINE_IDS:
        compiled = compiled_baseline(connector_id)
        plan = compiled.connector
        actions += len(plan.actions) if plan else 0
        queries += len(plan.queries) if plan else 0
        both = compiled.source is not None and compiled.connector is not None
        assert both == (connector_id == "defender-office"), connector_id
    assert (actions, queries) == (23, 27)


async def test_the_profile_comparison_finds_a_change() -> None:
    product = next(p for p in baseline.baseline_products() if p.connector_id == "defender-xdr")
    expected = baseline.expected_definition(product, await baseline.descriptions(product))
    changed = expected.model_copy(update={"limits": Limits(page_size=100, max_pages=MAX_PAGES)})
    assert baseline.profile_mismatches(changed, expected) == ["limits.pageSize"]
    assert compiled_baseline("defender-xdr") == expected


async def test_the_code_side_is_world_transport(provider: DevFileSecretsProvider) -> None:
    """The code side builds ``world_transport``'s transport by hand (only to skip the
    retry wait): it sends the very same request."""
    healthy = httpx.Response(200, json={"state": "ok"})
    today, built = Recorder(Scripted(healthy)), Recorder(Scripted(healthy))
    transport = world_transport(BASE_URL, provider, transport=today)
    await RemoteConnector(connector_profile("tenable"), transport).health()
    await build("code", "tenable", "connector", built, provider).health()
    assert [full_request(r) for _c, r in today.requests] == [
        full_request(r) for _c, r in built.requests
    ]


def test_the_log_comparison_names_the_case_and_the_field_never_a_value() -> None:
    one = baseline.wire_log([{"case": "a", "path": "/x", "bodySha256": "0" * 64}])
    other = baseline.wire_log([{"case": "a", "path": "/y", "bodySha256": "0" * 64}])
    assert baseline.log_mismatches(one, other) == ["a#0 path"]
    assert baseline.log_mismatches(one, one + one) == ["<length>"]


def test_the_golden_log_holds_no_value_but_the_synthetic_inputs() -> None:
    """Header names only, body hashes only: no token, no tenant value in a header."""
    for line in GOLDEN.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        assert set(entry) == {"bodySha256", "case", "headers", "method", "path", "query"}
        assert re.fullmatch(r"[0-9a-f]{64}", entry["bodySha256"])
        assert "authorization" in entry["headers"]
        assert all(name == name.lower() for name in entry["headers"])
    assert hashlib.sha256(GOLDEN.read_bytes()).hexdigest()


DOC_NETWORKS: Final = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
IPV4: Final = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\d.])")
EMAIL: Final = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
URL: Final = re.compile(r"https?://([^/\s:]+)")
REAL_TLDS: Final = re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:com|net|org|ch|de|eu|io|ru|cn)\b")


def _strings(value: JsonValue) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)


def test_all_data_in_the_definitions_is_fictional() -> None:
    """``test_fictional_data.py`` style, over every key, value and comment of
    ``connectors/``: documentation addresses and ``.example`` domains only."""
    texts: list[str] = []
    for path in sorted(CONNECTORS.rglob("*")):
        if path.is_file():
            raw = path.read_text(encoding="utf-8")
            texts.append(raw)
            if path.suffix == ".yaml":
                texts += list(_strings(load_yaml(raw.encode("utf-8"))))
    assert len(texts) > 17
    for text in texts:
        for found in IPV4.findall(text):
            address = ipaddress.ip_address(found)
            assert any(address in network for network in DOC_NETWORKS), found
        for domain in EMAIL.findall(text) + URL.findall(text):
            assert domain.lower().endswith(".example"), domain
        assert not REAL_TLDS.search(text)


async def _write_golden(provider: DevFileSecretsProvider) -> int:
    run = await record_all("code", provider)
    GOLDEN.parent.mkdir(parents=True, exist_ok=True)
    GOLDEN.write_text(golden_log(run.requests), encoding="utf-8")
    return len(run.requests)


def main(argv: list[str]) -> int:
    if argv != ["--write"]:
        sys.stderr.write("usage: test_content_equivalence.py --write\n")
        return 2
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "secrets.json"
        ensure_dev_secrets(path)
        count = asyncio.run(_write_golden(DevFileSecretsProvider(path)))
    sys.stdout.write(f"wrote {GOLDEN.relative_to(ROOT)} ({count} requests)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
