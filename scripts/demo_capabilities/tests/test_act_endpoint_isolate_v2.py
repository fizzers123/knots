"""NB-051: version 2 of `detection/act-defender-endpoint-endpoint-isolate.ipynb` is the demo's
action change of `scripts/demo_connectors/defender-endpoint/` (CN-031, K16) as an Act
notebook: look the machine up by its name, then isolate it by its id.

- **The same calls on its fixtures.** The notebook (`knots.testing.ActReplay`) and
  CN-031's script `actions/endpoint_isolate.py` (`knots.connector.testing.ReplayBroker`
  with the manifest the worker builds from CN-031's compiled definition) run on the same
  synthetic answers: the same requests with the same params, the same result or the same
  refusal code, in a run, a dry run, for a name two machines answer
  (`device_not_unique`) and for one no machine answers (`not_found`).
- **The same bytes at the product.** Both run again with every request sent through the
  worker's `BrokerChannel` on a `BrokerSession` of their own compiled definition (the
  notebook's: `capability.yaml` plus its declared requests, NB-011; the script's: CN-031's
  `connector.yaml`) to an in-process mock world, each on a fresh world, every request
  recorded byte for byte: the scenarios `isolate-by-name` (preview, then the isolation of
  exactly LAPTOP-ZH-0412) and `reimaged-name-refused` (a second machine with the same name:
  refused before any write, in the preview as in the run) give equal recordings, equal
  answers and an equal world afterwards.
- **The notebook checks** (`make notebooks-test`'s checks, NB-016) on version 1's folder with
  this folder's documents over it: the notebook's test at 100 % line coverage, the replay,
  the generated checks (error mapping, idempotency, target confinement) and the scenarios,
  its own two and version 1's two (NB-050), the query steps on the source's requests
  notebook; each scenario runs the notebook in the action sandbox to the end it means
  (`reimaged-name-refused`: `device_not_unique` after one lookup and no write).

Synthetic data only."""

import asyncio
import json
import logging
import shutil
import threading
from collections.abc import Coroutine, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import httpx
import pytest
from knots.connector import Refused
from knots.connector.protocol import Json
from knots.connector.testing import ReplayBroker, ReplayRefused, Result, _Failure
from knots.testing import ActReplay

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import ConnectorInstance, EgressPolicy, RequestBroker
from vibesoar_connector_sdk.broker.broker import BrokerSession
from vibesoar_connector_sdk.broker.channel import BrokerChannel
from vibesoar_connector_sdk.content import read_directory as read_definition
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import ACTION_KINDS
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_connectors_mock import build_suite, demo, ensure_dev_secrets
from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_contracts.enums import RiskClass
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.connectors.scenarios import in_process_world, run_check
from vibesoar_worker.connectors.scripts import manifest_for
from vibesoar_worker.notebooks import requests
from vibesoar_worker.notebooks.checks import CheckSettings, check_notebook
from vibesoar_worker.notebooks.folder import NotebookUnderTest, compile_folder, read_directory

ROOT: Final = Path(__file__).resolve().parents[3]
CHANGES: Final = ROOT / "scripts" / "demo_capabilities" / "detection"
SHIPPED: Final = ROOT / "capabilities" / "detection"
CN031: Final = ROOT / "scripts" / "demo_connectors" / "defender-endpoint"
SCRIPT: Final = CN031 / "actions" / "endpoint_isolate.py"
STEM: Final = "act-defender-endpoint-endpoint-isolate"
NOTEBOOK: Final = CHANGES / file_of(STEM)
FIXTURES: Final = CHANGES / "fixtures" / "defender-endpoint"
ACTION: Final = "endpoint.isolate"
ENDPOINT: Final = "defender-endpoint"
WORLD_URL: Final = "http://mock-world"
LAPTOP: Final = "device:laptop-zh-0412"
REIMAGED: Final = "7d3b5f9a1c2e4068b3d5f7a9c1e3052b4d6f8a07"
PARAMS: Final[dict[str, Json]] = {
    "deviceIds": [LAPTOP],
    "isolationType": "Full",
    "comment": "SEC-INC-48213: contain the credential stealer",
}

type Outcome = tuple[list[tuple[str, dict[str, str]]], str]
"""The calls (name, params) and the result's message or the refusal's code."""


def cn031() -> CompiledDefinition:
    return read_definition(CN031).compile().compiled


def script_replay(compiled: CompiledDefinition | None = None) -> ReplayBroker:
    return ReplayBroker(script=SCRIPT, manifest=manifest_for(compiled or cn031(), ACTION))


def fixture(name: str) -> Json:
    found: Json = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return found


def outcome(replay: ReplayBroker, *, dry_run: bool) -> Outcome:
    try:
        result: Result = replay.run(PARAMS, dry_run=dry_run)
    except Refused as refused:
        end = f"refused:{refused.code}"
    else:
        end = f"{result.message}:{','.join(result.targets)}"
    return [(call.name, dict(call.params)) for call in replay.calls], end


@pytest.mark.parametrize(
    ("lookup", "dry_run", "expected"),
    [
        ("machines_by_name", False, f"isolated:{LAPTOP}"),
        ("machines_by_name", True, f"would isolate:{LAPTOP}"),
        ("machines_by_name_two", False, "refused:device_not_unique"),
        ("machines_by_name_two", True, "refused:device_not_unique"),
        ("machines_by_name_none", False, "refused:not_found"),
        ("machines_by_name_none", True, "refused:not_found"),
    ],
)
def test_the_notebook_makes_the_script_s_calls_on_its_fixtures(
    lookup: str, dry_run: bool, expected: str
) -> None:
    ours = ActReplay.load(NOTEBOOK, fixtures=FIXTURES).answer("machines_by_name", fixture(lookup))
    theirs = script_replay().answer("machines_by_name", fixture(lookup))
    theirs.answer("machine_isolate", fixture("machine_isolate"))
    found = outcome(ours, dry_run=dry_run)
    assert found == outcome(theirs, dry_run=dry_run)
    calls, end = found
    assert end == expected
    names = [name for name, _ in calls]
    assert names == (
        ["machines_by_name"]
        if dry_run or "refused" in end
        else [
            "machines_by_name",
            "machine_isolate",
        ]
    )
    assert calls[0] == ("machines_by_name", {"name": "laptop-zh-0412"})


def test_a_testing_run_stops_at_the_write_as_the_script_does() -> None:
    for replay in (ActReplay.load(NOTEBOOK, fixtures=FIXTURES), script_replay()):
        replay.answer("machines_by_name", fixture("machines_by_name"))
        with pytest.raises(ReplayRefused) as stopped:
            replay.run(PARAMS, testing=True)
        assert stopped.value.code == "testing_dry_run_only"


def test_the_fixtures_are_cn031_s() -> None:
    """Equal but for their ``why``: that text names the notebook instead of the script."""
    renamed = {"machines_by_name_none": "machines_by_name-none"}
    renamed["machines_by_name_two"] = "machines_by_name-two"
    for path in sorted(FIXTURES.glob("*.json")):
        ours = json.loads(path.read_text(encoding="utf-8"))
        theirs = json.loads(
            (CN031 / "fixtures" / f"{renamed.get(path.stem, path.stem)}.json").read_text()
        )
        ours.pop("why"), theirs.pop("why")
        assert ours == theirs, path.name


type Recorded = tuple[str, bytes, tuple[tuple[str, str], ...], bytes]


@dataclass
class Product(httpx.AsyncBaseTransport):
    """The mock world, with every request it answered, byte for byte."""

    inner: httpx.AsyncBaseTransport
    suite: MockSuite
    admin: str
    seen: list[Recorded] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        headers = tuple((k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw)
        self.seen.append((request.method, request.url.raw_path, headers, body))
        return await self.inner.handle_async_request(request)

    async def reimage(self) -> None:
        """A second machine record with the laptop's name (the scenario's inject)."""
        machine = {
            "id": REIMAGED,
            "computerDnsName": demo.LAPTOP_FQDN,
            "osPlatform": "Windows11",
            "healthStatus": "Inactive",
        }
        event = {"product": ENDPOINT, "kind": "machine_onboarded", "payload": machine}
        async with httpx.AsyncClient(transport=self.inner, base_url=WORLD_URL) as client:
            done = await client.post(
                "/_world/prod/inject",
                json={"events": [event]},
                headers={"Authorization": f"Bearer {self.admin}"},
            )
        assert done.status_code == 200


def world(secrets: Path) -> tuple[Product, Path]:
    """A fresh PROD world; ``secrets`` holds the dev secrets both sides share (one token
    per product, so the recordings can be compared byte for byte)."""
    secrets_file = secrets / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    admin_file = secrets / "admin-secrets.json"
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite()
    sources = build_sources(generate=False)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(World("prod", suite, sources, "inventory", "off")),
    )
    admin = json.loads(admin_file.read_text(encoding="utf-8"))[ADMIN_TOKEN_REF]
    return Product(httpx.ASGITransport(app=app), suite, str(admin)), secrets_file


def broker_for(compiled: CompiledDefinition, secrets_file: Path, product: Product) -> RequestBroker:
    secrets = DevFileSecretsProvider(secrets_file)
    instance = ConnectorInstance(
        connector_id=compiled.id,
        base_url=WORLD_URL,
        attributes={"tenant": "prod"},
        secret_refs={compiled.auth.slot: f"{compiled.id}/api-token"},
    )
    http = HttpTransport(
        WORLD_URL,
        secrets,
        service="mock-world",
        policy=HttpPolicy(timeout_seconds=30.0, max_retries=0),
        transport=product,
        egress=EgressPolicy(["mock-world"]),
    )
    return RequestBroker(instance, compiled, secrets, http)


@pytest.fixture
def loop() -> Iterator[asyncio.AbstractEventLoop]:
    """The broker's event loop, in a thread of its own: a replay run is synchronous."""
    running = asyncio.new_event_loop()
    thread = threading.Thread(target=running.run_forever, daemon=True)
    thread.start()
    yield running
    running.call_soon_threadsafe(running.stop)
    thread.join(timeout=5)
    running.close()


class Live:
    """Answers a replay's requests through ``BrokerChannel`` on a session of the action's
    own compiled definition: what the worker's runner does for a script (CN-023)."""

    def __init__(
        self,
        compiled: CompiledDefinition,
        broker: RequestBroker,
        loop: asyncio.AbstractEventLoop,
        *,
        dry_run: bool,
    ) -> None:
        plan = compiled.connector
        assert plan is not None
        implementation = plan.actions[ACTION]
        assert isinstance(implementation, ScriptImplementation)
        params = IsolateParams.model_validate(PARAMS)
        session = BrokerSession(
            broker,
            read_mode=dry_run,
            dry_run=dry_run,
            testing=False,
            budget=len(params.targets()),
            action_id=ACTION,
        )
        self.channel = BrokerChannel(session, implementation, params, base_path=plan.base_path)
        self.loop = loop

    def call[T](self, work: Coroutine[object, object, T]) -> T:
        return asyncio.run_coroutine_threadsafe(work, self.loop).result(timeout=30)

    def queue(self, replay: ReplayBroker, name: str) -> None:
        """Sends the replay's last call and queues the product's answer (or its code)."""
        params: Mapping[str, str] = replay.calls[-1].params
        got = self.call(self.channel.handle({"name": name, "params": dict(params)}))
        if got.error is not None:
            replay.fail(name, got.error)
        else:
            replay.answer(name, got.body if isinstance(got.body, dict) else {})


class LiveNotebook(ActReplay):
    def __init__(self, live: Live) -> None:
        found = ActReplay.load(NOTEBOOK, fixtures=FIXTURES)
        super().__init__(found.flow.notebook, stem=STEM, path=NOTEBOOK)
        self.fixtures = None
        self.live = live

    def next_answer(self, name: str) -> Json | _Failure:
        self.live.queue(self, name)
        return super().next_answer(name)


class LiveScript(ReplayBroker):
    def __init__(self, live: Live, compiled: CompiledDefinition) -> None:
        super().__init__(script=SCRIPT, manifest=manifest_for(compiled, ACTION))
        self.live = live

    def next_answer(self, name: str) -> Json | _Failure:
        self.live.queue(self, name)
        return super().next_answer(name)


def notebook_compiled(tmp_path: Path) -> CompiledDefinition:
    """The Act notebook of version 1's ``capabilities/detection/`` with this folder's
    documents over it, compiled with NB-011's rules."""
    compiled = notebook_under_test(tmp_path).compiled
    assert compiled is not None
    return compiled


@dataclass
class Sent:
    outcome: Outcome
    recorded: list[Recorded]
    isolated: dict[str, str]
    actions: int


def run_live(
    tmp_path: Path, loop: asyncio.AbstractEventLoop, *, notebook: bool, reimaged: bool
) -> list[Sent]:
    """``isolate-by-name`` (or ``reimaged-name-refused``): the preview, then the run, on a
    fresh world, through the notebook or CN-031's script."""
    product, secrets_file = world(tmp_path)
    if reimaged:
        asyncio.run_coroutine_threadsafe(product.reimage(), loop).result(timeout=30)
    compiled = notebook_compiled(tmp_path / "folder") if notebook else cn031()
    found: list[Sent] = []
    for dry_run in (True, False):
        live = Live(compiled, broker_for(compiled, secrets_file, product), loop, dry_run=dry_run)
        replay: ReplayBroker = LiveNotebook(live) if notebook else LiveScript(live, compiled)
        product.seen = []
        ended = outcome(replay, dry_run=dry_run)
        found.append(
            Sent(
                ended,
                product.seen,
                dict(product.suite.defender_endpoint.isolated),
                len(product.suite.defender_endpoint.machine_actions),
            )
        )
    return found


def test_isolate_by_name_sends_the_script_s_bytes(
    tmp_path: Path, loop: asyncio.AbstractEventLoop
) -> None:
    """The preview changes nothing; the run isolates exactly that laptop and no other
    machine; the notebook's requests equal the script's byte for byte."""
    ours = run_live(tmp_path, loop, notebook=True, reimaged=False)
    theirs = run_live(tmp_path, loop, notebook=False, reimaged=False)
    preview, run = ours
    assert preview.outcome == (
        [("machines_by_name", {"name": "laptop-zh-0412"})],
        f"would isolate:{LAPTOP}",
    )
    assert [m for m, _, _, _ in preview.recorded] == ["GET"]
    assert (preview.isolated, preview.actions) == ({}, 0)
    assert run.outcome[1] == f"isolated:{LAPTOP}"
    assert [(m, p.split(b"?")[0]) for m, p, _, _ in run.recorded] == [
        ("GET", b"/mde/api/machines"),
        ("POST", f"/mde/api/machines/{demo.LAPTOP_MDE_ID}/isolate".encode()),
    ]
    assert run.isolated == {LAPTOP: "Full"}
    assert run.actions == 1
    for mine, script in zip(ours, theirs, strict=True):
        assert mine.outcome == script.outcome
        assert mine.recorded == script.recorded
        assert (mine.isolated, mine.actions) == (script.isolated, script.actions)


def test_a_reimaged_name_is_refused_before_any_write_as_the_script_does(
    tmp_path: Path, loop: asyncio.AbstractEventLoop
) -> None:
    ours = run_live(tmp_path, loop, notebook=True, reimaged=True)
    theirs = run_live(tmp_path, loop, notebook=False, reimaged=True)
    for sent in ours:
        assert sent.outcome == (
            [("machines_by_name", {"name": "laptop-zh-0412"})],
            "refused:device_not_unique",
        )
        assert [m for m, _, _, _ in sent.recorded] == ["GET"]
        assert (sent.isolated, sent.actions) == ({}, 0)
    for mine, script in zip(ours, theirs, strict=True):
        assert mine.outcome == script.outcome
        assert mine.recorded == script.recorded


def test_the_notebook_compiles_to_cn031_s_requests(tmp_path: Path) -> None:
    """The effective risk class (API and runner: the implementation's, else the kind's
    floor) is the same: CN-031 names the floor explicitly, the notebook leaves it to the
    kind (ND9: kinds and approvals unchanged); both are high."""
    ours, theirs = notebook_compiled(tmp_path), cn031()
    for compiled in (ours, theirs):
        assert compiled.connector is not None
    ours_action = ours.connector.actions[ACTION] if ours.connector else None
    theirs_action = theirs.connector.actions[ACTION] if theirs.connector else None
    assert isinstance(ours_action, ScriptImplementation)
    assert isinstance(theirs_action, ScriptImplementation)
    assert ours_action.uses == theirs_action.uses == ("machines_by_name", "machine_isolate")
    floor = ACTION_KINDS[ACTION].risk_floor
    assert (ours_action.risk_class or floor) == (theirs_action.risk_class or floor)
    assert (ours_action.risk_class or floor) is RiskClass.HIGH
    for name in ours_action.uses:
        assert ours.requests[name] == theirs.requests[name]
    assert ours.connector is not None
    assert theirs.connector is not None
    assert ours.connector.base_path == theirs.connector.base_path
    assert ours.headers == theirs.headers
    assert ours.auth == theirs.auth


def notebook_under_test(tmp_path: Path) -> NotebookUnderTest:
    folder = tmp_path / "capabilities" / "detection"
    shutil.copytree(SHIPPED, folder, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(
        CHANGES, folder, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__")
    )
    found, refused = compile_folder(read_directory(folder))
    assert not refused, [(r.file, r.path, r.reason) for r in refused]
    (wanted,) = [n for n in found if n.stem == STEM]
    return wanted


CHECKS: Final = {
    "unit_test",
    "replay",
    "error_mapping",
    "idempotency",
    "target_confinement",
    "scenario:isolate-by-name",
    "scenario:reimaged-name-refused",
    "scenario:contain-second-laptop",
    "scenario:unknown-device-refused",
}
"""Every check of the Act notebook: its own two scenarios and version 1's two (NB-050)."""


async def test_the_notebook_checks_pass(tmp_path: Path) -> None:
    report = await check_notebook(notebook_under_test(tmp_path), CheckSettings())
    assert {c.name for c in report.checks} >= CHECKS
    assert report.passed, [(c.name, c.lines) for c in report.checks if not c.passed]
    unit = report.check("unit_test")
    assert unit is not None
    assert "coverage 100.00 %" in unit.summary


def _script_runs(caplog: pytest.LogCaptureFixture) -> list[str]:
    """The runner's one line per run (``connector_script ... outcome=... code=...``)."""
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == "vibesoar.connector.scripts" and f"action={ACTION}" in r.getMessage()
    ]


@pytest.mark.parametrize(
    ("scenario", "runs"),
    [
        (
            "reimaged-name-refused",
            ["outcome=refused code=device_not_unique"] * 2,
        ),
        (
            "isolate-by-name",
            ["outcome=ok code=- requests=1 writes=0", "outcome=ok code=- requests=2 writes=1"],
        ),
    ],
)
async def test_each_scenario_runs_the_notebook_to_its_own_end(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, scenario: str, runs: list[str]
) -> None:
    """The scenario's action steps run the notebook in the action sandbox to the end the
    scenario means: ``reimaged-name-refused`` is refused by the notebook itself
    (``device_not_unique``, after its one lookup, before any write), never at the start.
    Only the run's own line is checked here; the lookup it sent is proven at the product
    by the wire test."""
    found = notebook_under_test(tmp_path)
    (job,) = [j for j in requests.check_jobs(found) if j.scenario_id == scenario]
    caplog.set_level(logging.INFO, logger="vibesoar.connector.scripts")
    world = in_process_world()
    try:
        result = await run_check(job, world, CheckSettings().connector)
    finally:
        await world.aclose()
    assert result.status is ConnectorRunStatus.PASSED, result
    lines = _script_runs(caplog)
    assert len(lines) == len(runs), lines
    for line, wanted in zip(lines, runs, strict=True):
        assert wanted in line, line
        assert "writes=0" in line or "writes=1" in wanted, line
