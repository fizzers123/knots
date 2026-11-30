"""The byte-exact proof of the Act notebooks (NB-050, ADR 0021 section 9 step 4, ND9).

Every ``execute`` case of ``test_content_equivalence.py``, dry and real (the mock world's,
in the examples' order, and the scripted ones), is sent twice: through today's
``DeclarativeConnector`` on ``connectors/<id>/`` and through the Act notebook of the
action in ``capabilities/<home>/`` (``act-<source>-<action>.ipynb``: the source's
``capability.yaml`` plus the notebook's declared request, compiled with NB-011's rules,
on its own broker). A recording transport keeps every request. The two recordings must be
equal **byte for byte** (method, raw path and query, every header with its value, the
``Idempotency-Key`` among them, the body), the two ``ExecutionResult``s equal, and the
notebooks' recording in the golden format must equal the ``execute`` lines of
``golden/wire-2026-11.jsonl`` byte for byte (that file is never rewritten).

Each of the 23 Act notebooks declares one request, today's ``action``, so it compiles to a
declarative implementation (NB-011); a notebook in script form would run in the action
sandbox (``vibesoar_worker.connectors.scripts``), and the proof would take it the same way.

Then, for every Act notebook on a fresh world: a dry run, a ``testing`` run and a canary
(a dry run in a ``testing`` run, as ``vibesoar_worker.canary.connectors`` sends it) never
write; and its plan shadow against PROD (the source's connector definition, ND13, and the
notebook itself) is 100 % ``same`` and sends nothing, counted at the mock world.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from uuid import uuid4

import httpx
import pytest
from knots.notebook import sha256 as notebook_sha256

from vibesoar_connector_sdk import Connector, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    DeclarativeConnector,
    RequestBroker,
    run_marks,
)
from vibesoar_connector_sdk.broker.seal import SealSink
from vibesoar_connector_sdk.content import load_yaml
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition, RequestImplementation
from vibesoar_connectors_mock import ScenarioEngine, build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.remote.wire import PROD_TENANT
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ConnectorRole, ConnectorShadowKind
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind, act_stem
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.notebooks import LoadedAct, NotebookConnector, NotebookRuntime
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.notebooks.folder import SOURCE_NAMESPACES

from .test_content_equivalence import (
    BASE_URL,
    BASELINE_IDS,
    EGRESS,
    GOLDEN,
    ROOT,
    USER_AGENT,
    Recorder,
    Run,
    Scripted,
    _clock,
    _no_sleep,
    action_params,
    attempt,
    compare,
    compiled_baseline,
    golden_log,
    instance,
    proven_requests,
    scripted_cases,
    serve_world,
    world_cases,
)
from .test_content_equivalence import build as build_content

CAPABILITIES: Final = ROOT / "capabilities"
EXECUTE: Final = "/connector/execute/"
SCRIPTED_KEYS: Final = {
    "scripted/action-key-model-dry-run": "k",
    "scripted/action-real": "k2",
    "scripted/action-with-key-retried": "k3",
    "scripted/action-refused-by-product": "k4",
}
"""The scripted cases that execute an action (Tenable's ``vuln.start_scan``) and the
idempotency key each sends."""


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    ensure_dev_secrets(path)
    return DevFileSecretsProvider(path)


@dataclass(frozen=True)
class ActNotebook:
    capability: Capability
    stem: str
    source_id: str
    action_id: str
    compiled: CompiledDefinition


def load_act_notebooks() -> dict[str, ActNotebook]:
    """Every Act notebook of ``capabilities/``, by action id, compiled with its folder."""
    found: dict[str, ActNotebook] = {}
    for capability in Capability:
        directory = CAPABILITIES / capability.value
        if not (directory / "capability.yaml").is_file():
            continue
        compilation = read_capability_directory(directory).compile(namespaces=SOURCE_NAMESPACES)
        compilation.raise_if_refused()
        for stem, notebook in sorted(compilation.notebooks.items()):
            if notebook.kind is not NotebookKind.ACT:
                continue
            meta = notebook.notebook.meta
            assert meta.source is not None
            assert meta.action is not None
            assert meta.action not in found, meta.action
            assert notebook.compiled is not None, stem
            found[meta.action] = ActNotebook(
                capability, stem, meta.source, meta.action, notebook.compiled
            )
    return found


ACTS: Final = load_act_notebooks()


def build_act(
    act: ActNotebook,
    inner: httpx.AsyncBaseTransport,
    provider: DevFileSecretsProvider,
    *,
    retries: int = 0,
    read_only: bool = False,
) -> tuple[DeclarativeConnector, RequestBroker]:
    """The action's Act notebook on the transport settings of ``build("content", ...)``:
    the same service name, user agent, egress and retries, the same instance (K9) and the
    same proven native dry run (CG7, K6: proven in TEST by ``read_purity``)."""
    http = HttpTransport(
        BASE_URL,
        provider,
        service="mock-world",
        policy=HttpPolicy(max_retries=retries, timeout_seconds=30),
        transport=inner,
        user_agent=USER_AGENT,
        egress=EGRESS,
        sleep=_no_sleep,
    )
    broker = RequestBroker(
        instance(act.source_id),
        act.compiled,
        provider,
        http,
        proven=proven_requests(act.compiled),
        read_only=read_only,
    )
    return DeclarativeConnector(act.compiled, broker, role=ConnectorRole.CONNECTOR), broker


def _action_of(case: str) -> str:
    """``<source>/connector/execute/<action>/<mode>`` -> ``<action>``."""
    return case.split(EXECUTE, 1)[1].rsplit("/", 1)[0]


def _world_execute_cases() -> list[str]:
    return [case.name for case in world_cases() if EXECUTE in case.name]


async def run_execute(act_side: bool, provider: DevFileSecretsProvider) -> Run:
    """Every ``execute`` case, the world's in the examples' order on one fresh world, then
    the scripted ones; through ``connectors/`` or through the Act notebooks."""
    recorder = Recorder(await serve_world(provider))
    outcomes: dict[str, JsonValue] = {}
    requests: list[tuple[str, httpx.Request]] = []
    for case in world_cases():
        if EXECUTE not in case.name:
            continue
        recorder.case = case.name
        connector: Connector = (
            build_act(ACTS[_action_of(case.name)], recorder, provider)[0]
            if act_side
            else build_content("content", case.connector_id, "connector", recorder, provider)
        )
        outcomes[case.name] = await attempt(case.call(connector))
    requests += recorder.requests
    for scripted in scripted_cases():
        name = f"scripted/{scripted.name}"
        if name not in SCRIPTED_KEYS:
            continue
        product = Recorder(Scripted(*scripted.answers()), case=name)
        connector = (
            build_act(ACTS["vuln.start_scan"], product, provider, retries=scripted.retries)[0]
            if act_side
            else build_content(
                "content",
                scripted.connector_id,
                "connector",
                product,
                provider,
                retries=scripted.retries,
            )
        )
        outcomes[name] = await attempt(scripted.call(connector))
        requests += product.requests
    return Run(outcomes, requests)


def _is_error(outcome: JsonValue) -> bool:
    return isinstance(outcome, dict) and "error" in outcome


def golden_execute_lines() -> str:
    """The ``execute`` lines of the frozen golden wire log, in its order."""
    lines = GOLDEN.read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(
        line
        for line in lines
        if EXECUTE in json.loads(line)["case"] or json.loads(line)["case"] in SCRIPTED_KEYS
    )


def expected_key(case: str) -> str:
    if case in SCRIPTED_KEYS:
        return SCRIPTED_KEYS[case]
    action_id = _action_of(case)
    mode = case.rsplit("/", 1)[1]
    return f"cn013-{action_id}-{mode}"


def test_the_23_act_notebooks_of_section_1_3_one_per_action_of_today() -> None:
    """Each notebook's stem is ``act_stem`` of its source and action (ND15)."""
    today = {
        action_id: source_id
        for source_id in BASELINE_IDS
        for action_id in (compiled_baseline(source_id).connector or _NoPlan()).actions
    }
    assert {a: act.source_id for a, act in ACTS.items()} == today
    assert len(ACTS) == 23
    per_capability = {c: sum(a.capability is c for a in ACTS.values()) for c in Capability}
    assert per_capability == {
        Capability.DETECTION: 6,
        Capability.IDENTITY: 10,
        Capability.FIREWALL_POLICY: 5,
        Capability.UEBA: 0,
        Capability.SANDBOX: 1,
        Capability.TICKETING: 1,
        Capability.ORCHESTRATION: 0,
    }
    for act in ACTS.values():
        assert act.stem == act_stem(act.source_id, act.action_id)
        plan = act.compiled.connector
        assert plan is not None
        assert list(plan.actions) == [act.action_id]
        assert act.compiled.source is None
        today_plan = compiled_baseline(act.source_id).connector
        assert today_plan is not None
        mine = plan.actions[act.action_id]
        assert isinstance(mine, RequestImplementation)
        assert mine == today_plan.actions[act.action_id]
        assert (
            act.compiled.requests[mine.request]
            == compiled_baseline(act.source_id).requests[mine.request]
        )
        assert plan.base_path == today_plan.base_path


class _NoPlan:
    actions: dict[str, object] = {}  # noqa: RUF012 - read only


async def test_every_execute_case_is_todays_bytes_result_and_golden_log(
    provider: DevFileSecretsProvider,
) -> None:
    content = await run_execute(False, provider)
    notebooks = await run_execute(True, provider)
    names = _world_execute_cases()
    assert len(names) == 2 * len(ACTS)
    assert set(content.outcomes) == set(notebooks.outcomes) == {*names, *SCRIPTED_KEYS}
    assert compare(content, notebooks) == []
    assert notebooks.outcomes == content.outcomes
    errors = [n for n in names if _is_error(notebooks.outcomes[n])]
    assert errors == [], "every mock world execute case succeeds"
    for case, request in notebooks.requests:
        assert request.headers["idempotency-key"] == expected_key(case), case
    log = golden_log(notebooks.requests)
    assert log == golden_log(content.requests)
    assert log == golden_execute_lines()
    for mode in ("dry", "run"):
        for act in ACTS.values():
            assert any(
                c.endswith(f"/execute/{act.action_id}/{mode}") for c, _ in notebooks.requests
            )


def _never_sinks() -> SealSink:
    msg = "an action run seals nothing in Bronze (ND9)"
    raise AssertionError(msg)


async def _never_hosts(_runtime: NotebookRuntime) -> KernelHost:
    msg = "an action run needs no kernel host"
    raise AssertionError(msg)


def routed(
    inner: httpx.AsyncBaseTransport,
    provider: DevFileSecretsProvider,
    source_id: str,
    base: Connector,
    *,
    retries: int = 0,
) -> NotebookConnector:
    """``notebooks``' connector of ``source_id``: its PROD Act notebooks loaded (version 1,
    the shipped files) in a PROD runtime whose brokers are ``build_act``'s; ``base`` is
    today's connector, which must never be asked."""

    def brokers(compiled: CompiledDefinition) -> RequestBroker:
        act = next(a for a in ACTS.values() if a.compiled == compiled)
        return build_act(act, inner, provider, retries=retries)[1]

    runtime = NotebookRuntime(
        mode="prod",
        brokers=brokers,
        sink=_never_sinks,
        host=_never_hosts,
        notebooks_dir=CAPABILITIES,
    )
    for act in ACTS.values():
        data = (CAPABILITIES / act.capability.value / file_of(act.stem)).read_bytes()
        runtime.acts[(act.source_id, act.action_id)] = LoadedAct(
            notebook_id=f"{act.capability.value}/{act.stem}",
            source_id=act.source_id,
            action_id=act.action_id,
            version=1,
            compiled=act.compiled,
            notebook=data,
            compiled_sha256="0" * 64,
            content_sha256=notebook_sha256(data),
        )
    return NotebookConnector(runtime, base, source_id, base_compiled=lambda: None)


async def run_routed(provider: DevFileSecretsProvider) -> tuple[Run, list[str]]:
    """``run_execute(True, ...)`` through ``NotebookConnector.execute``; the second value
    lists the cases whose base connector was asked (none may be)."""
    recorder = Recorder(await serve_world(provider))
    asked = Recorder(Scripted())
    outcomes: dict[str, JsonValue] = {}
    requests: list[tuple[str, httpx.Request]] = []
    for case in world_cases():
        if EXECUTE not in case.name:
            continue
        recorder.case = asked.case = case.name
        base = build_content("content", case.connector_id, "connector", asked, provider)
        connector = routed(recorder, provider, case.connector_id, base)
        outcomes[case.name] = await attempt(case.call(connector))
    requests += recorder.requests
    for scripted in scripted_cases():
        name = f"scripted/{scripted.name}"
        if name not in SCRIPTED_KEYS:
            continue
        product = Recorder(Scripted(*scripted.answers()), case=name)
        asked.case = name
        base = build_content("content", scripted.connector_id, "connector", asked, provider)
        connector = routed(product, provider, scripted.connector_id, base, retries=scripted.retries)
        outcomes[name] = await attempt(scripted.call(connector))
        requests += product.requests
    return Run(outcomes, requests), [case for case, _ in asked.requests]


async def test_in_notebooks_mode_every_execute_case_runs_through_its_act_notebook(
    provider: DevFileSecretsProvider,
) -> None:
    content = await run_execute(False, provider)
    notebooks, cases_the_base_connector_was_asked = await run_routed(provider)
    assert cases_the_base_connector_was_asked == []
    assert compare(content, notebooks) == []
    assert notebooks.outcomes == content.outcomes
    for case, request in notebooks.requests:
        assert request.headers["idempotency-key"] == expected_key(case), case
    assert golden_log(notebooks.requests) == golden_execute_lines()


async def serve_counted(provider: DevFileSecretsProvider) -> tuple[Recorder, MockSuite]:
    """A fresh mock world (``serve_world``'s, without the planted signal events) and its
    suite, whose snapshots say whether anything changed."""
    suite = build_suite(now=_clock)
    await ScenarioEngine(suite, now=_clock).replay(SEC_INC_48213)
    sources = build_sources(now=_clock, generate=False, scheduled_outages=False)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(Path("/nonexistent/mock-world-admin.json")),
        worlds=Worlds(World(PROD_TENANT, suite, sources, "demo", "off")),
        load_planters=False,
    )
    return Recorder(httpx.ASGITransport(app=app)), suite


def snapshot(suite: MockSuite) -> str:
    return json.dumps([m.snapshot() for m in suite.all()], sort_keys=True, default=str)


def dry_flags(requests: list[tuple[str, httpx.Request]]) -> list[object]:
    return [json.loads(request.content).get("dryRun") for _case, request in requests]


@pytest.mark.parametrize("action_id", sorted(ACTS))
async def test_a_dry_run_a_testing_run_and_a_canary_never_write(
    action_id: str, provider: DevFileSecretsProvider
) -> None:
    act = ACTS[action_id]
    params = action_params(action_id)
    recorder, suite = await serve_counted(provider)
    before = snapshot(suite)
    connector, _broker = build_act(act, recorder, provider)

    recorder.case = "dry"
    dry = await connector.execute(action_id, params, dry_run=True, idempotency_key="nb050-dry")
    assert dry.dry_run is True
    assert snapshot(suite) == before
    assert dry_flags(recorder.requests) == [True]

    recorder.case = "testing"
    with run_marks(testing=True), pytest.raises(BrokerRefusedError) as refused:
        await connector.execute(action_id, params, dry_run=False, idempotency_key="nb050-t")
    assert refused.value.code is BrokerRefusal.TESTING_DRY_RUN_ONLY
    assert [c for c, _r in recorder.requests if c == "testing"] == []

    recorder.case = "canary"
    with run_marks(testing=True):
        canary = await connector.execute(
            action_id, params, dry_run=True, idempotency_key="nb050-canary"
        )
    assert canary.dry_run is True
    assert snapshot(suite) == before
    assert dry_flags(recorder.requests) == [True, True]


async def test_the_plan_shadow_of_an_unchanged_act_notebook_is_all_same_and_sends_nothing(
    provider: DevFileSecretsProvider,
) -> None:
    """PROD is first the connector definition (ND13), then the notebook. Each action runs
    twice, a dry run and a real run, which render alike."""
    recorder, suite = await serve_counted(provider)
    before = snapshot(suite)
    candidates: list[shadow.ActPlanCandidate] = []
    for act in ACTS.values():
        _connector, broker = build_act(act, recorder, provider, read_only=True)
        prod = compiled_baseline(act.source_id)
        prod_http = HttpTransport(
            BASE_URL,
            provider,
            service="mock-world",
            policy=HttpPolicy(max_retries=0),
            transport=recorder,
            user_agent=USER_AGENT,
            egress=EGRESS,
        )
        prod_broker = RequestBroker(
            instance(act.source_id), prod, provider, prod_http, proven=proven_requests(prod)
        )
        for prod_compiled, prod_of in ((prod, prod_broker), (act.compiled, broker)):
            candidates.append(
                shadow.ActPlanCandidate(
                    source_id=act.source_id,
                    action_id=act.action_id,
                    notebook_id=f"{act.capability.value}/{act.stem}",
                    version_id=uuid4(),
                    version=1,
                    prod_version_id=uuid4(),
                    compiled=act.compiled,
                    broker=broker,
                    prod_compiled=prod_compiled,
                    prod_broker=prod_of,
                )
            )
    counted = 0
    for against in (PROD_IS_THE_CONNECTOR_DEFINITION, PROD_IS_THE_NOTEBOOK):
        plans = shadow.ShadowRecorder()
        mine = candidates[against::2]
        plans.set_act_candidates(mine)
        for act in ACTS.values():
            for _dry_run_then_real_run in range(2):
                assert plans.observe_action(
                    act.source_id, act.action_id, action_params(act.action_id)
                )
        _reads, found = plans.pending()
        assert set(found) == {c.key for c in mine}
        for key, plan in found.items():
            assert key[2] is ConnectorShadowKind.PLAN
            assert (plan.runs, plan.same, plan.render_errors) == (2, 2, 0)
            assert not plan.differing
            counted += plan.runs
    assert counted == 2 * 2 * len(ACTS)
    assert recorder.requests == []
    assert snapshot(suite) == before


DEMO_CONNECTORS: Final = ROOT / "scripts" / "demo_connectors"
DEMO_CAPABILITIES: Final = ROOT / "scripts" / "demo_capabilities"
PROD_IS_THE_CONNECTOR_DEFINITION: Final = 0
PROD_IS_THE_NOTEBOOK: Final = 1

STEP_EXCEPTIONS: Final = {
    ("fortinac", "quarantine-laptop.yaml", "release"): (
        "nac.release of the host the scenario quarantined two steps before: a scenario of"
        " act-fortinac-nac-release compiles to that one action and cannot quarantine first,"
        " and on a fresh tenant nothing is quarantined, so its `changed` cannot hold"
    ),
}
"""The steps of a connector scenario that no Act scenario holds, each with its reason."""
NO_NOTEBOOK_REASON: Final = (
    "taxii-cti-publish (AN-034) never becomes a notebook: only the publish step cti-sightings"
    " calls it, through the content runtime, so no Act notebook may post in its place"
)
STEP_EXCEPTIONS.update(
    {
        ("taxii-cti-publish", scenario, step): NO_NOTEBOOK_REASON
        for scenario, step in (
            ("report-a-sighting.yaml", "preview-the-sighting"),
            ("report-a-sighting.yaml", "publish-the-sighting"),
            ("report-a-sighting.yaml", "the-same-sighting-again"),
            ("the-writer-stays-in-its-collection.yaml", "post-to-the-read-collection"),
            ("the-writer-stays-in-its-collection.yaml", "an-unknown-status"),
            ("the-writer-stays-in-its-collection.yaml", "a-marking-definition-object"),
        )
    }
)


def _steps(path: Path) -> tuple[dict[str, JsonValue], list[dict[str, JsonValue]]]:
    document = load_yaml(path.read_bytes())
    assert isinstance(document, dict), path
    steps = document.get("steps")
    assert isinstance(steps, list), path
    header = {k: v for k, v in document.items() if k != "steps"}
    return header, [step for step in steps if isinstance(step, dict)]


def lost_steps(connectors: Path, capabilities: Path) -> list[tuple[str, str, str]]:
    """Every step of every connector scenario with an action, as ``(source, file, step id)``,
    that is not in an Act scenario with identical content: an action step in the scenario
    of the same file name of the Act notebook of its action, a query step (the sibling
    requests notebook's, NB-050) in one of the Act scenarios of that file. Each Act
    scenario also keeps the file's name, description and baseline."""
    lost: list[tuple[str, str, str]] = []
    for path in sorted(connectors.glob("*/scenarios/*.yaml")):
        source = path.parts[-3]
        header, steps = _steps(path)
        actions = sorted({str(s["action"]) for s in steps if "action" in s})
        if not actions:
            continue
        home = ACTS[actions[0]].capability.value if actions[0] in ACTS else None
        found: dict[str, list[dict[str, JsonValue]]] = {}
        for action in actions:
            mine = capabilities / (home or "-") / "scenarios" / act_stem(source, action) / path.name
            if mine.is_file():
                theirs, held = _steps(mine)
                assert theirs == header, mine
                found[action] = held
        for step in steps:
            if "action" in step:
                held = found.get(str(step["action"]), [])
            else:
                held = [s for found_steps in found.values() for s in found_steps]
            if step not in held:
                lost.append((source, path.name, str(step.get("id"))))
    return lost


def test_every_step_of_every_connector_scenario_is_in_an_act_scenario() -> None:
    """The v1 Act scenarios (``capabilities/``) against the connector scenarios they were
    split from (``connectors/*/scenarios``): nothing lost but the listed exceptions."""
    lost = lost_steps(ROOT / "connectors", CAPABILITIES)
    assert sorted(lost) == sorted(STEP_EXCEPTIONS)


def test_every_step_of_cn031s_scenarios_is_in_an_act_scenario() -> None:
    """CN-031's version 2 scenarios (``scripts/demo_connectors/*/scenarios``) against the
    version 2 Act notebooks of NB-051 (``scripts/demo_capabilities/``, its folder)."""
    if not DEMO_CAPABILITIES.is_dir():
        pytest.skip("scripts/demo_capabilities/ is NB-051's folder; it is not merged yet")
    assert lost_steps(DEMO_CONNECTORS, DEMO_CAPABILITIES) == []
