"""The checks of a notebook that declares requests (Bronze intake, Bronze requests, Act):
CN-022's replay and generated checks on its compiled definition, reused by import, and
the TEST pipeline that runs the notebook's own code on what its requests answered.

**Replay** (``replay``): the compiled definition (the source's manifest plus this
notebook's declared requests, ND1) through ``vibesoar_worker.connectors.replay``:
every request rendered with the kinds' example params, answered from the notebook's
``fixtures/<source>/<request>.json`` or else the in-process mock world, every mapping
applied, the envelope and the records checked.

**Generated checks and scenarios** (``read_purity``, ``target_confinement``,
``idempotency``, ``error_mapping``, ``scenario:<id>``): the ``CheckJob``s of
``vibesoar_worker.connectors.scenarios.planned_jobs`` for the compiled definition, run in a
fresh TEST tenant of the mock world (the worker: a confined child each). An Act notebook in
script form (several requests) travels in its jobs under its compiled script path and runs
in the action sandbox as that notebook (NB-050); an Act notebook's jobs carry its source's
requests notebook of the same folder (``sibling_requests``), where its scenarios' query
steps run.

**TEST pipeline** (``test_run``, test ids ``pipeline:<role>:<operation>``): for an intake
notebook its ``events`` and ``inventory`` reads, for a requests notebook each query kind
with its example params, are sent by the broker to a fresh TEST tenant of the in-process
mock world (fixtures first) and every page is recorded. Then the notebook runs in the
sandbox, one tick or one query per call, on exactly those pages (``knots.testing``'s
``BronzeReplay`` and ``RequestsReplay``, through a generated test of fixed code that reads
the pages from a file), and the worker validates what it did: a requests notebook's answer
against the query kind's result model (CG8, ``record_invalid``), at most its ``maxItems``
(``too_many_items``), citing only items sealed in that call (``answer_ref_unknown``, ND8);
an intake tick's proposed cursor not beyond its newest sealed item (``cursor_ahead``,
ND5). A refusal inside the notebook fails with its code (``answer_missing``,
``request_undeclared``, ...). Results are test ids and codes only, never a value.
"""

import contextlib
import json
import re
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

import httpx
from pydantic import Field, JsonValue, ValidationError

from vibesoar_connector_sdk import ConnectorError, SecretsProvider
from vibesoar_connector_sdk.broker import RequestBroker
from vibesoar_connector_sdk.content import resolve_query_kind
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connector_sdk.kinds import QueryKind
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.notebooks import NotebookGateCheckName, NotebookKind
from vibesoar_worker.connectors import replay, scenarios
from vibesoar_worker.connectors.replay import ReplayReport, TestResult
from vibesoar_worker.connectors.scenarios import CheckJob, ScenarioWorld
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.notebooks.folder import SOURCE_NAMESPACES, NotebookUnderTest
from vibesoar_worker.notebooks.sandbox import run_test_files

TEST_RUN: Final = NotebookGateCheckName.TEST_RUN.value
PIPELINE: Final = "pipeline"
PIPELINE_DIR: Final = "knots-pipeline"
PIPELINE_TEST: Final = f"{PIPELINE_DIR}/test_knots_pipeline.py"
PLAN_FILE: Final = "plan.json"
OUT_DIR: Final = f"{PIPELINE_DIR}/out"
NOTEBOOK_FAILED: Final = "notebook_failed"
NOT_RUN: Final = "notebook_not_run"
RECORD_INVALID: Final = "record_invalid"
TOO_MANY_ITEMS: Final = "too_many_items"
ANSWER_REF_UNKNOWN: Final = "answer_ref_unknown"
CURSOR_AHEAD: Final = "cursor_ahead"
INVALID_RESPONSE: Final = "invalid_response"
_HOP_HEADERS: Final = frozenset({"content-encoding", "content-length", "transfer-encoding"})
_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{1,63}$")

GENERATED_TEST: Final = '''"""KNOTS TEST pipeline (generated, NB-016): the notebook on the
pages its requests answered in a TEST tenant. Fixed code: the pages come from
plan.json, the results go to out/."""

import json
from pathlib import Path

from knots import NotebookRefused
from knots.items import thaw
from knots.testing import BronzeReplay, RequestsReplay

HERE = Path(__file__).resolve().parent
PLAN = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
NOTEBOOK = HERE.parent / PLAN["notebook"]


def _code(error):
    code = getattr(error, "code", None)
    return code if isinstance(code, str) else None


def _one(call):
    if PLAN["kind"] == "bronze_requests":
        replay = RequestsReplay.load(NOTEBOOK)
    else:
        replay = BronzeReplay.load(NOTEBOOK)
    for page in call["pages"]:
        replay.answer(page["request"], page["body"])
    if PLAN["kind"] == "bronze_requests":
        done = replay.call(call["kind"], call["params"])
        return {
            "records": [thaw(r) for r in done.records],
            "refs": list(done.refs),
            "truncated": bool(done.truncated),
            "items": [i.id for i in done.items],
        }
    done = replay.tick(operation=call["operation"], since=call["since"])
    times = [i.record.get("occurredAt") for i in done.items if i.record is not None]
    return {
        "items": [i.id for i in done.items],
        "times": [t for t in times if isinstance(t, str)],
        "advanced": done.advanced,
        "requests": [c.name for c in done.calls],
    }


def test_pipeline():
    out = HERE / "out"
    out.mkdir(exist_ok=True)
    for index, call in enumerate(PLAN["calls"]):
        try:
            result = _one(call)
        except (Exception, NotebookRefused) as error:
            result = {"error": _code(error) or "notebook_failed"}
        (out / f"{index}.json").write_text(json.dumps(result), encoding="utf-8")
'''


def compiled_of(notebook: NotebookUnderTest) -> CompiledDefinition:
    compiled = notebook.compiled
    if compiled is None or notebook.compilation.compilation is None:
        msg = "the notebook declares no requests"
        raise ValueError(msg)
    return compiled


async def run_replay(notebook: NotebookUnderTest) -> ReplayReport:
    """CN-022's replay tests of the notebook's compiled definition, from its fixtures."""
    return await replay.replay_definition(
        compiled_of(notebook),
        notebook.connector_files(),
        shipped_prerequisites=notebook.kind is NotebookKind.BRONZE_REQUESTS,
    )


def check_jobs(notebook: NotebookUnderTest) -> list[CheckJob]:
    """The generated checks and author scenarios the deploy to TEST runs (CN-022's
    ``planned_jobs``), for the notebook's compiled definition and its scenarios. A
    product the mock world does not model has no TEST stage (K13): no jobs.

    A requests notebook's query examples may need an action it does not declare (NB-020).
    The worker hands the lending definition to the job, so the confined child that runs
    the check never reads it (NB-025)."""
    compilation = notebook.compilation.compilation
    compiled = compiled_of(notebook)
    if compilation is None or not replay.modelled(compiled.id):
        return []
    jobs = scenarios.planned_jobs(
        compiled, compilation.canonical_json, compilation.sha256, notebook.connector_files()
    )
    if notebook.kind is NotebookKind.ACT:
        sibling = sibling_requests(notebook)
        if sibling is None:
            return jobs
        canonical, digest = sibling
        update: dict[str, object] = {
            "sibling_definition": canonical.decode("ascii"),
            "sibling_definition_sha256": digest,
        }
        return [job.model_copy(update=update) for job in jobs]
    if notebook.kind is not NotebookKind.BRONZE_REQUESTS:
        return jobs
    flagged = [job.model_copy(update={"shipped_prerequisites": True}) for job in jobs]
    donor = shipped_donor(compiled)
    if donor is None:
        return flagged
    return [scenarios.with_shipped_definition(job, donor) for job in flagged]


def sibling_requests(notebook: NotebookUnderTest) -> tuple[bytes, str] | None:
    """The compiled definition (canonical JSON, SHA-256) of the requests notebook of an Act
    notebook's source in the same folder (NB-050), or ``None``: its scenarios' query steps
    run on it."""
    stem = f"bronze-{notebook.meta.source}-requests"
    found = notebook.folder.compile(namespaces=SOURCE_NAMESPACES).notebooks.get(stem)
    compilation = found.compilation if found is not None else None
    if compilation is None:
        return None
    return compilation.canonical_json, compilation.sha256


def shipped_donor(compiled: CompiledDefinition) -> CompiledDefinition | None:
    """The source's shipped definition that lends a missing prerequisite action to one of
    the notebook's query examples (``replay.shipped_prerequisite``), or ``None``."""
    for operation in replay.operations(compiled):
        if operation.kind != "query" or operation.name is None:
            continue
        donor = replay.shipped_prerequisite(compiled, operation.name)
        if donor is not None:
            return donor
    return None


def check_label(job: CheckJob) -> str:
    return job.check.value if job.scenario_id is None else f"scenario:{job.scenario_id}"


class RecordingTransport(replay.ReplayTransport):
    """The replay transport that keeps every page it answered for the request in progress."""

    def __init__(
        self, fixtures: Mapping[str, bytes], fallback: httpx.AsyncBaseTransport | None
    ) -> None:
        super().__init__(fixtures, fallback)
        self.pages: list[tuple[str, bytes]] = []

    def start(self, request: str) -> None:
        super().start(request)
        self.pages = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        token = request.method == "POST" and request.url.path.endswith(replay.TOKEN_PATH_SUFFIX)
        response = await super().handle_async_request(request)
        if token:
            return response
        body = await response.aread()
        self.pages.append((self.current or "", body))
        headers = {k: v for k, v in response.headers.items() if k.lower() not in _HOP_HEADERS}
        return httpx.Response(response.status_code, content=body, headers=headers)


@dataclass
class PipelineCall:
    """One call of the TEST pipeline and the pages its requests answered."""

    operation: replay.Operation
    since: str | None = None
    params: dict[str, JsonValue] = field(default_factory=dict)
    pages: list[dict[str, JsonValue]] = field(default_factory=list)
    error: str | None = None

    @property
    def test_id(self) -> str:
        return f"{PIPELINE}:{self.operation.label}"

    def plan(self) -> dict[str, JsonValue]:
        return {
            "operation": self.operation.kind,
            "kind": self.operation.name,
            "since": self.since,
            "params": dict(self.params),
            "pages": list[JsonValue](self.pages),
        }


def pipeline_operations(notebook: NotebookUnderTest) -> list[replay.Operation]:
    compiled = compiled_of(notebook)
    wanted: tuple[str, tuple[str, ...]]
    if notebook.kind is NotebookKind.BRONZE_INTAKE:
        wanted = ("source", ("events", "inventory"))
    elif notebook.kind is NotebookKind.BRONZE_REQUESTS:
        wanted = ("connector", ("query",))
    else:
        return []
    return [
        o
        for o in replay.operations(compiled)
        if o.role == wanted[0] and o.kind in wanted[1] and not o.script
    ]


def _pages(found: Sequence[tuple[str, bytes]]) -> list[dict[str, JsonValue]] | None:
    pages: list[dict[str, JsonValue]] = []
    for request, body in found:
        try:
            parsed: JsonValue = json.loads(body)
        except ValueError:
            return None
        pages.append({"request": request, "body": parsed})
    return pages


async def record_calls(
    notebook: NotebookUnderTest, world: ScenarioWorld | None, *, timeout_seconds: float = 30.0
) -> list[PipelineCall]:
    """Every pipeline call sent once by the broker, fixtures first, else a fresh TEST
    tenant of ``world`` (deleted afterwards); a product without a model only from fixtures."""
    compiled = compiled_of(notebook)
    operations = pipeline_operations(notebook)
    if not operations:
        return []
    tenant: str | None = None
    fallback: httpx.AsyncBaseTransport | None = None
    secrets_provider: SecretsProvider = replay.MemorySecrets(
        {f"{compiled.id}/api-token": "pipeline-token-0001"}
    )
    base_url, egress = replay.WORLD_URL, None
    if world is not None and replay.modelled(compiled.id):
        tenant = await world.create_tenant()
        secrets_provider = world.admin.tenant_secrets(tenant)
        fallback, base_url, egress = world.transport, world.base_url, world.egress
    transport = RecordingTransport(notebook.connector_files(), fallback)
    calls: list[PipelineCall] = []
    since = scenarios.fixture_since(world.clock if world is not None else scenarios.wall_clock)
    try:
        broker = replay.broker_for(
            compiled,
            secrets_provider,
            transport,
            base_url=base_url,
            tenant=tenant or "prod",
            egress=egress,
            policy=HttpPolicy(max_retries=0, timeout_seconds=timeout_seconds),
        )
        connectors = {
            role: replay.connector_for(broker, role) for role in {o.role for o in operations}
        }
        policy = HttpPolicy(max_retries=0, timeout_seconds=timeout_seconds)
        if notebook.kind is NotebookKind.BRONZE_REQUESTS:
            await _prerequisites(
                compiled,
                lambda donor: replay.broker_for(
                    donor,
                    secrets_provider,
                    transport,
                    base_url=base_url,
                    tenant=tenant or "prod",
                    egress=egress,
                    policy=policy,
                ),
                transport,
                since,
            )
        for operation in operations:
            call = PipelineCall(operation)
            if operation.kind == "events":
                call.since = since.isoformat()
            if operation.kind == "query" and operation.name is not None:
                call.params = (
                    replay.example_query(compiled.id, operation.name, compiled=compiled) or {}
                )
            transport.start(operation.request)
            try:
                await replay.call(
                    connectors[operation.role],
                    operation,
                    connector_id=compiled.id,
                    since=since,
                    idempotency_key=f"pipeline-{operation.slug}-{secrets.token_hex(4)}",
                    compiled=compiled,
                )
            except (ConnectorError, replay.ExampleMissingError) as error:
                call.error = (
                    replay.FIXTURE_MISSING if transport.missing else replay.failure_code(error)
                )
            else:
                pages = _pages(transport.pages)
                if pages is None:
                    call.error = INVALID_RESPONSE
                else:
                    call.pages = pages
            calls.append(call)
    except ConnectorError as error:
        code = replay.failure_code(error)
        calls = [PipelineCall(o, error=code) for o in operations]
    finally:
        if world is not None and tenant is not None:
            await world.delete_tenant(tenant)
    return calls


async def _prerequisites(
    compiled: CompiledDefinition,
    broker_for: Callable[[CompiledDefinition], RequestBroker],
    transport: RecordingTransport,
    since: datetime,
) -> None:
    """A requests notebook's query examples whose prerequisite action it does not declare
    (``vuln.start_scan`` for tenable's ``scan``, NB-020): sent once for real through the
    source's shipped definition on the same TEST tenant, before the queries."""
    done: set[str] = set()
    for operation in replay.operations(compiled):
        if operation.kind != "query" or operation.name is None:
            continue
        donor = replay.shipped_prerequisite(compiled, operation.name)
        action_id = replay.query_prerequisite(compiled.id, operation.name)
        action = replay.prerequisite_action(donor, action_id) if donor and action_id else None
        if donor is None or action is None or action.name is None or action.name in done:
            continue
        done.add(action.name)
        transport.start(action.request)
        with contextlib.suppress(ConnectorError, replay.ExampleMissingError):
            await replay.call(
                replay.connector_for(broker_for(donor), "connector"),
                action,
                connector_id=donor.id,
                since=since,
                idempotency_key=f"pipeline-prerequisite-{action.slug}-{secrets.token_hex(4)}",
            )


class RequestsOut(ContractModel):
    records: list[dict[str, JsonValue]] = Field(max_length=10_000)
    refs: list[str] = Field(max_length=10_000)
    truncated: bool
    items: list[str] = Field(max_length=100_000)


class TickOut(ContractModel):
    items: list[str] = Field(max_length=100_000)
    times: list[str] = Field(max_length=100_000)
    advanced: str | None = None
    requests: list[str] = Field(max_length=10_000)


class FailedOut(ContractModel):
    error: str = Field(max_length=200)


def _moment(text: str) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _query_kind(notebook: NotebookUnderTest, kind: str | None) -> QueryKind | None:
    if kind is None:
        return None
    found = resolve_query_kind(compiled_of(notebook), kind, notebook.compilation.kinds)
    return found if isinstance(found, QueryKind) else None


def judge_requests(notebook: NotebookUnderTest, call: PipelineCall, raw: bytes) -> str | None:
    """A requests notebook's answer (ND8, CG8): ``None`` if it holds, else the code."""
    try:
        failed = FailedOut.model_validate_json(raw)
    except ValidationError:
        pass
    else:
        return failed.error if _CODE.match(failed.error) else NOTEBOOK_FAILED
    try:
        out = RequestsOut.model_validate_json(raw)
    except ValidationError:
        return NOTEBOOK_FAILED
    if not set(out.refs) <= set(out.items):
        return ANSWER_REF_UNKNOWN
    query_kind = _query_kind(notebook, call.operation.name)
    if query_kind is None:
        return None
    if len(out.records) > query_kind.max_items:
        return TOO_MANY_ITEMS
    model = query_kind.result_model
    if model is not None:
        for record in out.records:
            try:
                model.model_validate(record)
            except ValidationError:
                return RECORD_INVALID
    return None


def judge_tick(raw: bytes, since: str | None) -> str | None:
    """An intake tick (ND5): ``None`` if its proposed cursor is within what it sealed."""
    try:
        failed = FailedOut.model_validate_json(raw)
    except ValidationError:
        pass
    else:
        return failed.error if _CODE.match(failed.error) else NOTEBOOK_FAILED
    try:
        out = TickOut.model_validate_json(raw)
    except ValidationError:
        return NOTEBOOK_FAILED
    if out.advanced is None:
        return None
    proposed = _moment(out.advanced)
    times = [m for m in (_moment(t) for t in out.times) if m is not None]
    newest = max(times) if times else (_moment(since) if since else None)
    if proposed is None or newest is None or proposed > newest:
        return CURSOR_AHEAD
    return None


async def run_pipeline(
    notebook: NotebookUnderTest,
    settings: SandboxSettings,
    world: ScenarioWorld | None,
) -> list[TestResult]:
    """The TEST pipeline of an intake or requests notebook: one test result per call."""
    calls = await record_calls(notebook, world)
    runnable = [c for c in calls if c.error is None]
    results = {c.test_id: TestResult(c.test_id, c.error) for c in calls if c.error is not None}
    if runnable:
        plan: dict[str, JsonValue] = {
            "notebook": notebook.file,
            "kind": notebook.kind.value,
            "calls": [c.plan() for c in runnable],
        }
        files = {
            notebook.file: notebook.data,
            **notebook.source_fixtures(),
            PIPELINE_TEST: GENERATED_TEST.encode("utf-8"),
            f"{PIPELINE_DIR}/{PLAN_FILE}": json.dumps(plan).encode("utf-8"),
        }
        run = await run_test_files(
            files, notebook=notebook.file, test=PIPELINE_TEST, settings=settings, collect=OUT_DIR
        )
        for index, call in enumerate(runnable):
            raw = run.collected.get(f"{index}.json")
            if raw is None:
                reason: str | None = NOT_RUN
            elif notebook.kind is NotebookKind.BRONZE_REQUESTS:
                reason = judge_requests(notebook, call, raw)
            else:
                reason = judge_tick(raw, call.since)
            results[call.test_id] = TestResult(call.test_id, reason)
    return [results[c.test_id] for c in calls]


__all__ = [
    "PIPELINE",
    "TEST_RUN",
    "PipelineCall",
    "RecordingTransport",
    "check_jobs",
    "check_label",
    "compiled_of",
    "judge_requests",
    "judge_tick",
    "pipeline_operations",
    "record_calls",
    "run_pipeline",
    "run_replay",
]
