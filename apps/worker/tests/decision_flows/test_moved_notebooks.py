"""NB-033 (ADR 0021 section 1.3, NB7, ND13): the 9 decision flows of ``flows/`` moved into
their capabilities as ``capabilities/<capability>/decide-<point>.ipynb``, with their tests
and scenarios. The points, catalogs, fallbacks and outcome rules stay where they are
(``vibesoar_worker.flows.decisions`` and the capabilities' specs); nothing KNOTS decides
changes:

1. **Byte for byte:** every cell of a moved notebook is its flow's cell, and the file is
   its flow's file with only ``metadata.knots`` replaced by the Decide declaration
   (``NotebookMeta``: kind, capability, decision point; a flow's ``maxClassification``
   would stay, none of the 9 has one); the tests move with only the notebook's path
   changed, the scenarios unchanged.
2. **Every input of the existing decision tests** (one parametrised test): the decision
   suites run in a child pytest with :class:`Recorder`, which records every batch a
   shipped decision flow gets, in process (``knots.testing.Flow.run``) or in the flow
   sandbox (``FlowRunner.run``, with the answers of its lookups). Each input is replayed
   through the flow and through its moved notebook: the replay of the flow is what the
   test saw, and the moved notebook gives the same decisions, verdicts, scores, factors
   and findings (the whole records), the same skips and the same rejections.
3. **The real life cycle and the decision shadow**, on the scratch database of this
   package: today's flows of ``flows/`` in PROD; the content repository commits the moved
   notebooks; the API's notebook sync registers each as **the next version of its flow**
   (the ``flows`` row moves, one flow per decision point stays); the worker's notebook
   jobs test it at 100 %, the API deploys it to TEST, the worker runs its TEST pipeline
   and its scenarios; a second admin starts a shadow run against the PROD flow, fed by the
   ``DecisionRunner``'s own PROD runs on the flows' scenario inputs and the points'
   synthetic inputs: **100 % same**; then the four-eyes promotion with the reviewed shadow
   run, and the moved notebooks in PROD decide the same inputs alike.

The suites of check 2 are the ones NB-033 names plus the phishing triage's own
(``phishing/``, ``signal_intake/test_phishing_triage.py``) and ``ueba/test_decision.py``,
so every moved notebook has inputs. Scenario runs execute in child processes against
scratch databases; their inputs are the scenarios themselves, which run on the moved
notebooks in check 3.

``capabilities/`` holds fictional data only (``test_notebook_equivalence.py``): the moved
files are unchanged, and the firewall flows' catch-all network ``0.0.0.0/0`` (the
any-to-any rules) stays, as it must for the outcome rules (see the NB-033 report,
"Contract change needed": the fictional-data check accepts exactly ``0.0.0.0/0``, as
``packages/db/tests/seed_demo/scanner.py`` does).
"""

import copy
import dataclasses
import hashlib
import importlib
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Generator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
import yaml
from knots._json import Json
from knots._json import JsonObject as KnotsObject
from knots.items import SealedItem, Tick
from knots.notebook import Notebook
from knots.protocol import Lookup, Op, RecordKind
from knots.testing import Flow, FlowResult, Lookups, _MemoryBackend
from pydantic import JsonValue
from sqlalchemy import select

from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.flows import service as flow_api
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import lifecycle
from vibesoar_api.notebooks import sync as notebook_sync
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.content_tests import ScenarioRunStatus, ShadowRunCreate, ShadowRunStatus
from vibesoar_contracts.decisions import Decision, DecisionStatus, FallbackReason
from vibesoar_contracts.enums import Capability, Classification, Role
from vibesoar_contracts.flows import (
    DECISION_POINT_STAGES,
    DecisionPoint,
    FlowRunStatus,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import NotebookDeploy, NotebookKind, NotebookMeta, NotebookPromote
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows import decisions
from vibesoar_worker.flows.lookups import LookupHandler, LookupScope, LookupSource, no_lookups
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.runner import FlowRunner, RunOutcome
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.shadow import TAP
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.notebooks import jobs

from .conftest import FLOWS, ROOT, Repo, Sessions, register, server_url

CAPABILITIES: Final = ROOT / "capabilities"
MOVED: Final[dict[str, tuple[Capability, str, DecisionPoint]]] = {
    "simple-detection": (
        Capability.DETECTION,
        "decide-detection-rules",
        DecisionPoint.DETECTION_RULES,
    ),
    "simple-phishing-triage": (
        Capability.DETECTION,
        "decide-phishing-triage",
        DecisionPoint.PHISHING_TRIAGE,
    ),
    "simple-sod": (Capability.IDENTITY, "decide-identity-sod", DecisionPoint.IDENTITY_SOD),
    "simple-jml": (Capability.IDENTITY, "decide-identity-jml", DecisionPoint.IDENTITY_JML),
    "simple-firewall-risk": (
        Capability.FIREWALL_POLICY,
        "decide-firewall-change-risk",
        DecisionPoint.FIREWALL_CHANGE_RISK,
    ),
    "simple-firewall-recert": (
        Capability.FIREWALL_POLICY,
        "decide-firewall-recertification",
        DecisionPoint.FIREWALL_RECERTIFICATION,
    ),
    "simple-ueba": (Capability.UEBA, "decide-ueba-user-risk", DecisionPoint.UEBA_USER_RISK),
    "simple-sample-score": (Capability.UEBA, "decide-sample-score", DecisionPoint.SAMPLE_SCORE),
    "simple-vuln-priority": (
        Capability.TICKETING,
        "decide-vulnerability-priority",
        DecisionPoint.VULNERABILITY_PRIORITY,
    ),
}
"""Each decision flow of ``flows/`` and the Decide notebook that continues it (section 1.3
of ``docs/history/notebooks/NOTEBOOKS_BACKLOG.md``, ND13, ND14)."""
OLD_PATH: Final = 'Path(__file__).with_name("flow.ipynb")'
FICTIONAL: Final[dict[str, tuple[tuple[str, str], ...]]] = {}
"""Changes of a moved test besides its path for the fictional-data rule: none (the
addresses are documentation addresses, and ``0.0.0.0/0`` is the catch-all network)."""
SHADOW_BATCHES: Final = 3
"""Reviewed batches a flow kind's promotion needs (the flows' ``shadowBatches``, L8)."""
JUSTIFICATION: Final = "NB-033: the decision flows become Decide notebooks, bank change CHG-60033."
TESTS: Final = ROOT / "apps" / "worker" / "tests"
SUITES: Final = (
    "apps/worker/tests/decision_flows",
    "apps/worker/tests/identity_decisions",
    "apps/worker/tests/firewall_decisions",
    "apps/worker/tests/vulnerability_priority",
    "apps/worker/tests/ueba/test_flow_in_prod.py",
    "apps/worker/tests/detection/test_simple.py",
    "apps/worker/tests/phishing/test_decision_spec.py",
    "apps/worker/tests/signal_intake/test_phishing_triage.py",
    "apps/worker/tests/ueba/test_decision.py",
)
"""The decision tests NB-033 names, plus the phishing triage's and UEBA's spec tests."""
NAMED: Final = SUITES[:6]
RECORD_TO: Final = "NB033_RECORD_TO"
"""The file the child pytest's :class:`Recorder` appends its cases to (JSON lines)."""
BOOTSTRAP: Final = (
    "import importlib, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "module = importlib.import_module('decision_flows.test_moved_notebooks')\n"
    "sys.path.pop(0)\n"
    "import pytest\n"
    "sys.exit(pytest.main(sys.argv[2:], plugins=[module.Recorder()]))\n"
)


def admin(login: str) -> Principal:
    return Principal(
        user_id=login,
        display_name=login,
        roles=frozenset({Role.PLATFORM_ADMIN}),
        max_classification=Classification.CONFIDENTIAL,
    )


ADMIN1, ADMIN2 = admin("admin1"), admin("admin2")


def now() -> datetime:
    return datetime.now(UTC)


def notebook_id(flow_id: str) -> str:
    capability, stem, _ = MOVED[flow_id]
    return f"{capability.value}/{stem}"


def folder_of(flow_id: str) -> Path:
    return CAPABILITIES / MOVED[flow_id][0].value


def notebook_file(flow_id: str) -> Path:
    return folder_of(flow_id) / file_of(MOVED[flow_id][1])


def notebook_test(flow_id: str) -> Path:
    return folder_of(flow_id) / "tests" / f"test_{MOVED[flow_id][1].replace('-', '_')}.py"


def scenario_folder(flow_id: str) -> Path:
    return folder_of(flow_id) / "scenarios" / MOVED[flow_id][1]


def files_below(folder: Path) -> dict[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def written(document: object) -> bytes:
    """A notebook as the flows and the moved notebooks are written (nbformat's layout)."""
    return (json.dumps(document, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def code_cells(document: dict[str, JsonValue]) -> list[JsonValue]:
    cells = document["cells"]
    assert isinstance(cells, list)
    return [c["source"] for c in cells if isinstance(c, dict) and c["cell_type"] == "code"]


def code_bytes(source: JsonValue) -> bytes:
    text_ = "".join(str(s) for s in source) if isinstance(source, list) else str(source)
    return text_.encode("utf-8")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_the_nine_decide_notebooks_of_section_1_3_are_the_nine_decision_flows() -> None:
    flows = sorted(
        p.name
        for p in FLOWS.iterdir()
        if (p / "flow.ipynb").is_file()
        and Notebook.parse((p / "flow.ipynb").read_bytes()).flow_meta().decision_point
    )
    assert flows == sorted(MOVED)
    decide = sorted(
        p.relative_to(CAPABILITIES).as_posix() for p in CAPABILITIES.glob("*/decide/decide-*")
    )
    assert decide == sorted(
        f"{capability}/{file_of(stem)}"
        for capability, stem in (notebook_id(f).split("/") for f in MOVED)
    )
    assert sorted(point for _, _, point in MOVED.values()) == sorted(
        p for p in DecisionPoint if p in DECISION_POINT_STAGES
    )


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_every_code_cell_is_its_flows_cell_byte_for_byte(flow_id: str) -> None:
    """The cells stay whole (markdown, ids, tags and outputs too); only ``metadata.knots``
    changes, so the flow's file with the moved declaration is the file; and the code that
    runs is the flow's: the same script, the same parameters."""
    source_bytes = (FLOWS / flow_id / "flow.ipynb").read_bytes()
    moved_bytes = notebook_file(flow_id).read_bytes()
    source, moved = json.loads(source_bytes), json.loads(moved_bytes)
    assert len(code_cells(source)) >= 3
    assert code_cells(moved) == code_cells(source)
    assert [code_bytes(c) for c in code_cells(moved)] == [code_bytes(c) for c in code_cells(source)]
    assert moved["cells"] == source["cells"]
    assert written(source) == source_bytes
    expected = copy.deepcopy(source)
    expected["metadata"]["knots"] = moved["metadata"]["knots"]
    assert written(expected) == moved_bytes
    assert moved["metadata"]["knots"] != source["metadata"]["knots"]
    assert {k: v for k, v in moved.items() if k != "metadata"} == {
        k: v for k, v in source.items() if k != "metadata"
    }
    old, new = Notebook.parse(source_bytes), Notebook.parse(moved_bytes)
    assert new.script().text == old.script().text
    assert new.parameter_defaults() == old.parameter_defaults()


def expected_meta(flow_id: str) -> NotebookMeta:
    """The Decide declaration; a decision flow's lookup cap stays (NB-030 part 5), though
    none of the 9 names one."""
    capability, _, point = MOVED[flow_id]
    raw = json.loads((FLOWS / flow_id / "flow.ipynb").read_bytes())["metadata"]["knots"]
    assert raw["decisionPoint"] == point.value
    return NotebookMeta(
        kind=NotebookKind.DECIDE,
        capability=capability,
        decision_point=point,
        max_classification=raw.get("maxClassification"),
    )


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_metadata_knots_is_the_decide_declaration(flow_id: str) -> None:
    """The declaration compiles in its capability and passes the SDK's lint, with the
    file name's prefix."""
    raw = json.loads(notebook_file(flow_id).read_bytes())["metadata"]["knots"]
    meta = NotebookMeta.model_validate(raw)
    assert meta == expected_meta(flow_id)
    assert DECISION_POINT_STAGES[MOVED[flow_id][2]][0] is meta.capability
    old = Notebook.parse((FLOWS / flow_id / "flow.ipynb").read_bytes())
    assert Notebook.parse(notebook_file(flow_id).read_bytes()).max_classification() == (
        old.max_classification()
    )
    compiled = read_capability_directory(folder_of(flow_id)).compile()
    assert MOVED[flow_id][1] in compiled.notebooks
    assert not [r for r in compiled.refused if r.file == f"capabilities/{notebook_id(flow_id)}"]
    Flow.load(notebook_file(flow_id))


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_the_test_and_the_scenarios_move_with_their_content(flow_id: str) -> None:
    source = (FLOWS / flow_id / "test_flow.py").read_text(encoding="utf-8")
    stem = MOVED[flow_id][1]
    assert source.count(OLD_PATH) == 1
    expected = source.replace(OLD_PATH, f'Path(__file__).resolve().parents[1] / "{stem}.ipynb"')
    for before, after in FICTIONAL.get(flow_id, ()):
        assert before in expected
        expected = expected.replace(before, after)
    assert notebook_test(flow_id).read_text(encoding="utf-8") == expected
    scenarios = files_below(FLOWS / flow_id / "scenarios")
    assert len([p for p in scenarios if p.endswith(".yaml")]) >= 2
    assert files_below(scenario_folder(flow_id)) == scenarios


def shipped() -> dict[str, tuple[str, str]]:
    """Each shipped decision flow's notebook hash and code (the script of its cells)."""
    found: dict[str, tuple[str, str]] = {}
    for flow_id in MOVED:
        data = (FLOWS / flow_id / "flow.ipynb").read_bytes()
        found[flow_id] = (sha(data), Notebook.parse(data).script().text)
    return found


def plain(value: object) -> JsonValue:
    """A JSON copy (the recorder keeps what the run got, not a reference to it)."""
    copied: JsonValue = json.loads(json.dumps(value, allow_nan=False))
    return copied


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def result_view(result: FlowResult) -> JsonObject:
    """Everything an in-process run emitted, skipped or wrote, in order."""
    return {
        "emitted": [[e.kind.value, e.record, e.item] for e in result.emitted],
        "skipped": [[s.item, s.reason, list(s.fields)] for s in result.skipped],
        "written": [[w.dataset, w.record, w.item] for w in result.written],
    }


def sink_view(status: str, sink: RunSink) -> JsonObject:
    """What KNOTS keeps of a run of a decision flow (``RunSink``, validated): each item's
    decision record (verdict, score, factors, findings, ...), its detections, the items
    whose record was rejected and why, the skipped items, and the counts."""
    return {
        "status": status,
        "decisions": {
            item: record.model_dump(mode="json", by_alias=True)
            for item, record in sorted(sink.decisions.items())
        },
        "detections": {
            item: [d.model_dump(mode="json", by_alias=True) for d in found]
            for item, found in sorted(sink.detections.items())
        },
        "rejectedItems": {
            item: list(fields) for item, fields in sorted(sink.rejected_items.items())
        },
        "outcomes": {
            item: [o.status.value, o.reason, list(o.fields)]
            for item, o in sorted(sink.outcomes.items())
        },
        "reasons": dict(sorted(sink.reasons.items())),
        "accepted": sink.accepted,
        "rejected": sink.rejected,
    }


class Recorder:
    """A pytest plugin for the child run: records every batch a shipped decision flow
    gets, with what the test saw of the run, as JSON lines in ``$NB033_RECORD_TO``.

    - ``knots.testing.Flow.run`` of a shipped flow's code: the batch, the parameters, the
      fake lookups and the result (or the exception);
    - ``FlowRunner.run`` of a shipped flow's version: the batch, the parameters the
      runner passes (the declared ones), every lookup with its answer, the run's status
      and what its ``RunSink`` kept.

    It changes no argument and no result; a recorded run is the test's own run."""

    def __init__(self) -> None:
        self.out = Path(os.environ[RECORD_TO])
        self.current: str | None = None
        self.reports: dict[str, str] = {}
        flows = shipped()
        self.by_sha = {digest: flow_id for flow_id, (digest, _) in flows.items()}
        self.by_script = {script: flow_id for flow_id, (_, script) in flows.items()}

    def write(self, case: Mapping[str, object]) -> None:
        with self.out.open("a", encoding="utf-8") as found:
            found.write(json.dumps({"nodeid": self.current, **case}, allow_nan=False) + "\n")

    def pytest_configure(self, config: pytest.Config) -> None:
        del config
        self.patch_testing()
        self.patch_runner()

    def patch_testing(self) -> None:
        original = Flow.run
        recorder = self

        def run(
            flow: Flow,
            batch: Sequence[Mapping[str, object]] = (),
            *,
            parameters: Mapping[str, object] | None = None,
            lookups: Lookups | None = None,
            inputs: Mapping[str, Sequence[Mapping[str, object] | SealedItem]] | None = None,
            tick: Tick | None = None,
        ) -> FlowResult:
            def call() -> FlowResult:
                return original(
                    flow, batch, parameters=parameters, lookups=lookups, inputs=inputs, tick=tick
                )

            flow_id = recorder.by_script.get(flow.notebook.script().text)
            if flow_id is None or inputs is not None or tick is not None:
                return call()
            case: dict[str, object] = {
                "flowId": flow_id,
                "via": "testing",
                "batch": plain([dict(i) for i in batch]),
                "parameters": plain(dict(parameters or {})),
                "lookups": None if lookups is None else plain(dataclasses.asdict(lookups)),
            }
            try:
                result = call()
            except Exception as error:
                recorder.write({**case, "view": {"error": describe(error)}})
                raise
            recorder.write({**case, "view": plain(result_view(result))})
            return result

        setattr(Flow, "run", run)  # noqa: B010 - the child run's recorder only

    def patch_runner(self) -> None:
        original = FlowRunner.run
        recorder = self

        async def run(
            runner: FlowRunner,
            ref: VersionRef,
            environment: RunEnvironment,
            batch: list[JsonObject],
            *,
            parameters: JsonObject | None = None,
            lookups: LookupSource | None = None,
            record: bool = True,
            cap: Classification | None = None,
            sandbox: SandboxSettings | None = None,
        ) -> RunOutcome:
            flow_id = recorder.by_sha.get(ref.notebook_sha256)
            if flow_id is None:
                return await original(
                    runner,
                    ref,
                    environment,
                    batch,
                    parameters=parameters,
                    lookups=lookups,
                    record=record,
                    cap=cap,
                    sandbox=sandbox,
                )
            answers: list[JsonValue] = []
            source = lookups or no_lookups()

            def recording(scope: LookupScope) -> LookupHandler:
                handler = source(scope)

                async def lookup(what: Lookup, args: JsonObject) -> JsonValue:
                    asked = plain(args)
                    answer = await handler(what, args)
                    answers.append([what.value, asked, plain(answer)])
                    return answer

                return lookup

            given = plain(parameters or {})
            outcome = await original(
                runner,
                ref,
                environment,
                batch,
                parameters=parameters,
                lookups=recording,
                record=record,
                cap=cap,
                sandbox=sandbox,
            )
            recorder.write(
                {
                    "flowId": flow_id,
                    "via": "runner",
                    "batch": plain(batch),
                    "parameters": given,
                    "answers": answers,
                    "view": plain(sink_view(outcome.record.status.value, outcome.sink)),
                }
            )
            return outcome

        setattr(FlowRunner, "run", run)  # noqa: B010 - the child run's recorder only

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_protocol(
        self, item: pytest.Item, nextitem: pytest.Item | None
    ) -> Generator[None, object, object]:
        del nextitem
        self.current = item.nodeid
        try:
            return (yield)
        finally:
            self.current = None

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call" or report.outcome != "passed":
            self.reports[report.nodeid] = report.outcome

    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        del session
        with self.out.open("a", encoding="utf-8") as found:
            found.write(json.dumps({"reports": self.reports}) + "\n")


def describe(error: BaseException) -> str:
    return f"{type(error).__name__}: {error}"


@dataclass(frozen=True)
class Case:
    nodeid: str | None
    flow_id: str
    via: str
    batch: list[JsonObject]
    parameters: JsonObject
    lookups: JsonObject | None
    answers: list[JsonValue]
    view: JsonObject


@dataclass(frozen=True)
class Recording:
    cases: list[Case]
    reports: dict[str, str]

    def of(self, flow_id: str) -> list[Case]:
        return [c for c in self.cases if c.flow_id == flow_id]


def _object(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


def read_recording(path: Path) -> Recording:
    cases: list[Case] = []
    reports: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = _object(json.loads(line))
        if "reports" in raw:
            reports = {str(k): str(v) for k, v in _object(raw["reports"]).items()}
            continue
        batch, answers = raw["batch"], raw.get("answers") or []
        assert isinstance(batch, list)
        assert isinstance(answers, list)
        lookups = raw.get("lookups")
        nodeid = raw.get("nodeid")
        cases.append(
            Case(
                nodeid=nodeid if isinstance(nodeid, str) else None,
                flow_id=str(raw["flowId"]),
                via=str(raw["via"]),
                batch=[_object(i) for i in batch],
                parameters=_object(raw["parameters"]),
                lookups=_object(lookups) if lookups is not None else None,
                answers=answers,
                view=_object(raw["view"]),
            )
        )
    return Recording(cases, reports)


@pytest.fixture(scope="module")
def recorded(database_url: str, tmp_path_factory: pytest.TempPathFactory) -> Recording:
    """The decision suites run once in a child pytest with the recorder (the database is
    required there, so no test of theirs is skipped and every PROD run is recorded). The
    database only has to be reachable: the child's tests make their own scratch databases."""
    del database_url
    out = tmp_path_factory.mktemp("nb033") / "cases.jsonl"
    env = {**os.environ, RECORD_TO: str(out), "VIBESOAR_REQUIRE_DB": "1"}
    for name in ("VIBESOAR_DATABASE_URL", "VIBESOAR_TEST_DATABASE_URL"):
        env[name] = server_url() if name == "VIBESOAR_DATABASE_URL" else env.get(name, "")
    if not env["VIBESOAR_TEST_DATABASE_URL"]:
        del env["VIBESOAR_TEST_DATABASE_URL"]
    done = subprocess.run(  # noqa: S603 - this interpreter, fixed arguments
        [
            sys.executable,
            "-c",
            BOOTSTRAP,
            str(TESTS),
            "-q",
            "-p",
            "no:cacheprovider",
            f"--ignore={Path(__file__).resolve()}",
            *SUITES,
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        timeout=1800,
        check=False,
    )
    tail = done.stdout.decode(errors="replace")[-3000:]
    assert done.returncode == 0, tail
    recording = read_recording(out)
    assert recording.reports, tail
    assert set(recording.reports.values()) == {"passed"}, {
        k: v for k, v in recording.reports.items() if v != "passed"
    }
    return recording


class ReplayedBackend(_MemoryBackend):
    """The in-process backend with what the flow sandbox does instead: every record goes
    into a ``RunSink`` as the runner's channel puts it there (validated, rejected with a
    reason), and every lookup is answered with the answer the recorded run got."""

    def __init__(self, case: Case, checked: KnotsObject, sink: RunSink) -> None:
        super().__init__([_knots(i) for i in case.batch], checked, Lookups())
        self.sink = sink
        self.recorded: dict[str, list[Json]] = {}
        for entry in case.answers:
            assert isinstance(entry, list)
            what, args, answer = entry
            known: Json = json.loads(json.dumps(answer))
            self.recorded.setdefault(canonical([what, args]), []).append(known)

    def emit(self, kind: RecordKind, record: KnotsObject, item: str | None) -> None:
        self.spend(Op.EMIT)
        self.sink.accept(kind, _object(plain(record)), item)

    def skip(self, item: str, reason: str | None, fields: Sequence[str]) -> None:
        self.spend(Op.SKIP)
        self.sink.skip(item, reason, list(fields))

    def lookup(self, what: Lookup, args: KnotsObject) -> Json:
        self.spend(Op.LOOKUP)
        answers = self.recorded.get(canonical([what.value, args]))
        if not answers:
            msg = "a lookup the recorded run did not make"
            raise LookupError(msg)
        return answers.pop(0)


def _objects(value: JsonValue) -> dict[str, KnotsObject]:
    return {str(k): _knots(v) for k, v in _object(value).items()}


def _lists(value: JsonValue) -> dict[str, list[KnotsObject]]:
    found: dict[str, list[KnotsObject]] = {}
    for key, entries in _object(value).items():
        assert isinstance(entries, list)
        found[str(key)] = [_knots(e) for e in entries]
    return found


def _knots(value: JsonValue) -> KnotsObject:
    copied: Json = json.loads(json.dumps(_object(value)))
    assert isinstance(copied, dict)
    return copied


def _knots_value(value: JsonValue) -> Json:
    copied: Json = json.loads(json.dumps(value))
    return copied


def fakes(raw: JsonObject) -> Lookups:
    """The recorded ``knots.testing.Lookups`` of a test, field by field."""
    return Lookups(
        hosts=_objects(raw["hosts"]),
        services=_objects(raw["services"]),
        entities=_objects(raw["entities"]),
        edges=_lists(raw["edges"]),
        rulebase=_lists(raw["rulebase"]),
        entitlements=_lists(raw["entitlements"]),
    )


def replay(flow: Flow, case: Case) -> JsonObject:
    """``case`` through ``flow`` in process, as the case's test ran it."""
    if case.via == "testing":
        lookups = None if case.lookups is None else fakes(case.lookups)
        try:
            result = flow.run(case.batch, parameters=case.parameters, lookups=lookups)
        except Exception as error:
            return {"error": describe(error)}
        return _object(plain(result_view(result)))
    declared = flow.notebook.parameter_defaults()
    checked = flow.notebook.check_parameters(
        {k: _knots_value(v) for k, v in case.parameters.items() if k in declared}
    )
    sink = RunSink.for_batch(list(case.batch))
    backend = ReplayedBackend(case, checked, sink)
    status = FlowRunStatus.SUCCEEDED.value
    try:
        flow._run(backend, None)
    except Exception:
        status = FlowRunStatus.FAILED.value
    return _object(plain(sink_view(status, sink)))


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_the_moved_notebook_decides_every_input_of_the_decision_tests_alike(
    flow_id: str, recorded: Recording
) -> None:
    """The replay of the flow is the test's run, and the moved notebook's replay equals it."""
    cases = recorded.of(flow_id)
    assert cases, flow_id
    old, new = Flow.load(FLOWS / flow_id / "flow.ipynb"), Flow.load(notebook_file(flow_id))
    decided = 0
    for case in cases:
        before = replay(old, case)
        assert before == case.view, (case.nodeid, case.via)
        after = replay(new, case)
        assert after == before, (case.nodeid, case.via)
        decisions_ = after.get("decisions") or {}
        emitted = after.get("emitted") or []
        assert isinstance(decisions_, dict)
        assert isinstance(emitted, list)
        decided += len(decisions_) + len(emitted)
    assert decided > 0, flow_id


def test_every_named_decision_suite_gave_inputs(recorded: Recording) -> None:
    """Five suites run a shipped flow in the flow sandbox; the others decide in process,
    or by the KNOTS default without a registered flow."""
    by_suite = {
        suite: {c.flow_id for c in recorded.cases if c.nodeid and c.nodeid.startswith(suite)}
        for suite in SUITES
    }
    assert all(by_suite[suite] for suite in NAMED), by_suite
    assert set().union(*by_suite.values()) == set(MOVED)
    run_in_the_flow_sandbox = {c.flow_id for c in recorded.cases if c.via == "runner"}
    assert run_in_the_flow_sandbox == {
        "simple-detection",
        "simple-firewall-recert",
        "simple-firewall-risk",
        "simple-sample-score",
        "simple-ueba",
    }


@dataclass
class World:
    owner: Sessions
    sessions: Sessions
    repo: Repo
    settings: FlowApiSettings
    content: ConnectorContentSettings
    ctx: jobs.JobContext


@pytest.fixture
def world(owner: Sessions, sessions: Sessions, repo: Repo) -> World:
    return World(
        owner=owner,
        sessions=sessions,
        repo=repo,
        settings=FlowApiSettings(repository=repo.path, shadow_batches=SHADOW_BATCHES),
        content=ConnectorContentSettings(),
        ctx=jobs.JobContext(
            sessions,
            repo.repository(),
            SandboxSettings(),
            scenario_server=server_url(),
            flow_child=False,
        ),
    )


def write_moved(repo: Repo) -> None:
    """The moved notebooks as the content repository receives them: each folder's
    ``capability.yaml``, the notebook, its test and its scenarios."""
    for flow_id in MOVED:
        folder = folder_of(flow_id)
        stem = MOVED[flow_id][1]
        files = {
            "capability.yaml": (folder / "capability.yaml").read_bytes(),
            file_of(stem): notebook_file(flow_id).read_bytes(),
            notebook_test(flow_id).relative_to(folder).as_posix(): notebook_test(
                flow_id
            ).read_bytes(),
        }
        for relative, data in files_below(scenario_folder(flow_id)).items():
            files[f"scenarios/{stem}/{relative}"] = data
        for relative, data in files.items():
            target = repo.path / "capabilities" / folder.name / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)


async def version_row(owner: Sessions, flow_id: str, number: int) -> db.FlowVersion:
    async with owner() as session:
        row = await session.get(db.FlowVersion, (flow_id, number), populate_existing=True)
        assert row is not None
        return row


async def today_and_moved(world: World) -> None:
    """Today's decision flows in PROD (version 1, from ``flows/``), then the moved
    notebooks committed and synced by the API: each the next version (2) of its flow, one
    flow per decision point (LR-3)."""
    for flow_id in MOVED:
        world.repo.copy_flow(flow_id)
    today = world.repo.commit("Today's decision flows")
    for flow_id, (_, _, point) in MOVED.items():
        await register(world.owner, world.repo, flow_id, today, point=point)
    write_moved(world.repo)
    world.repo.commit("NB-033: the decision flows move into their capabilities")
    async with world.sessions() as session, session.begin():
        synced = await notebook_sync.sync(
            session, ADMIN1, world.repo.repository(), world.settings, world.content, now()
        )
    assert synced.refused == []
    assert sorted((r.notebook_id, r.version) for r in synced.registered) == sorted(
        (notebook_id(f), 2) for f in MOVED
    )
    async with world.owner() as session:
        flows = {f.id: f for f in await session.scalars(select(db.Flow))}
    assert sorted(flows) == sorted(MOVED)
    for flow_id, (capability, stem, point) in MOVED.items():
        flow = flows[flow_id]
        assert (flow.capability_id, flow.notebook_stem, flow.notebook_kind) == (
            capability,
            stem,
            NotebookKind.DECIDE,
        )
        assert (flow.decision_point, flow.stage, flow.source_id) == (
            point,
            DECISION_POINT_STAGES[point][1],
            None,
        )
        assert (flow.repository_path, flow.moved_from_path) == (
            f"capabilities/{capability.value}/{file_of(stem)}",
            f"flows/{flow_id}/",
        )
        moved = await version_row(world.owner, flow_id, 2)
        assert moved.status is FlowVersionStatus.DRAFT
        assert (moved.notebook_sha256, moved.test_sha256) == (
            sha(notebook_file(flow_id).read_bytes()),
            sha(notebook_test(flow_id).read_bytes()),
        )
        history = await version_row(world.owner, flow_id, 1)
        assert history.status is FlowVersionStatus.IN_PROD


async def to_test(world: World, flow_id: str) -> None:
    """The worker's test job, the API's deploy (admin1, the author), the worker's TEST
    pipeline and the version's scenarios."""
    capability, stem, _ = MOVED[flow_id]
    report = await jobs.unit_test_flow_version(world.ctx, notebook_id(flow_id), 2)
    assert report is not None
    assert report.sufficient, (flow_id, report.summary)
    row = await version_row(world.owner, flow_id, 2)
    assert row.status is FlowVersionStatus.TESTED, flow_id
    async with world.sessions() as session, session.begin():
        await lifecycle.deploy(
            session,
            ADMIN1,
            world.settings,
            world.content,
            capability,
            stem,
            2,
            NotebookDeploy(
                commit_sha=row.commit_sha,
                notebook_sha256=row.notebook_sha256,
                justification=JUSTIFICATION,
            ),
            world.repo.repository(),
            now(),
        )
    status = await jobs.run_flow_test_pipeline(world.ctx, notebook_id(flow_id), 2)
    assert status is FlowRunStatus.SUCCEEDED, flow_id
    async with world.owner() as session:
        runs = list(
            await session.scalars(
                select(db.ScenarioRun.id).where(
                    db.ScenarioRun.flow_id == flow_id,
                    db.ScenarioRun.version == 2,
                    db.ScenarioRun.status == ScenarioRunStatus.RUNNING,
                )
            )
        )
    scenarios = [p for p in files_below(scenario_folder(flow_id)) if p.endswith(".yaml")]
    assert len(runs) == len(scenarios) >= 2, flow_id
    statuses = await jobs.execute_scenario_runs(world.ctx, notebook_id(flow_id), runs)
    assert statuses == [ScenarioRunStatus.PASSED] * len(runs), flow_id


async def start_shadow(world: World, flow_id: str) -> uuid.UUID:
    row = await version_row(world.owner, flow_id, 2)
    async with world.sessions() as session, session.begin():
        shadow = await flow_api.start_shadow_run(
            session,
            ADMIN2,
            flow_id,
            2,
            ShadowRunCreate(commit_sha=row.commit_sha, batches=SHADOW_BATCHES),
            now(),
        )
    return uuid.UUID(shadow.id)


async def all_same(world: World, flow_id: str, shadow_id: uuid.UUID) -> None:
    """A completed shadow run whose every decision is ``same`` (published coarse, LR-2)."""
    async with world.owner() as session:
        run = await session.get(db.ShadowRun, shadow_id, populate_existing=True)
    assert run is not None
    assert (run.status, run.batches, run.error_summary) == (
        ShadowRunStatus.COMPLETED,
        SHADOW_BATCHES,
        None,
    ), flow_id
    assert run.same > 0, flow_id
    assert (run.changed, run.new, run.missing, run.changed_fields) == (0, 0, 0, []), flow_id


async def promote(world: World, flow_id: str, shadow_id: uuid.UUID) -> None:
    """The four-eyes promotion (admin2: neither the author nor the deployer)."""
    capability, stem, _ = MOVED[flow_id]
    row = await version_row(world.owner, flow_id, 2)
    async with world.sessions() as session, session.begin():
        await lifecycle.promote(
            session,
            ADMIN2,
            world.settings,
            world.content,
            NotebookSettings(),
            capability,
            stem,
            2,
            NotebookPromote(
                commit_sha=row.commit_sha,
                notebook_sha256=row.notebook_sha256,
                test_sha256=row.test_sha256,
                reviewed_shadow_run_ids=[str(shadow_id)],
                justification=JUSTIFICATION,
                restore_previous=RestorePrevious.ALLOWED,
                note="Diff, tests, scenarios and the 100 % same decision shadow reviewed.",
            ),
            world.repo.repository(),
            now(),
        )
    assert (await version_row(world.owner, flow_id, 2)).status is FlowVersionStatus.IN_PROD
    assert (await version_row(world.owner, flow_id, 1)).status is FlowVersionStatus.RETIRED


def inputs_of(flow_id: str) -> list[tuple[str, dict[str, JsonValue]]]:
    """The decision inputs of the flow's scenarios and of its point's TEST pipeline, each
    subject once (a pending request of a subject is reused)."""
    found: dict[str, dict[str, JsonValue]] = {}
    folder = FLOWS / flow_id / "scenarios"
    for path in sorted(folder.glob("*.yaml")):
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        for entry in loaded.get("decisionInputs", []):
            context = entry.get("context")
            if "contextRef" in entry:
                context = json.loads((folder / entry["contextRef"]).read_text(encoding="utf-8"))
            found.setdefault(str(entry["subject"]), dict(context or {}))
    for item in decisions.synthetic_items(MOVED[flow_id][2]):
        found.setdefault(item.subject, dict(item.context))
    return sorted(found.items())


def decision_view(found: Decision) -> JsonValue:
    """A stored decision without its row's identity: status, fallback and the record."""
    raw = found.model_dump(mode="json", by_alias=True)
    kept = {
        k: v for k, v in raw.items() if k not in {"id", "requestedAt", "decidedAt", "decidedBy"}
    }
    return plain(kept)


async def decide(
    sessions: Sessions,
    runner: decisions.DecisionRunner,
    point: DecisionPoint,
    part: Sequence[tuple[str, dict[str, JsonValue]]],
) -> list[Decision]:
    """Requests for ``part``, then one PROD run of the point (the ``DecisionRunner``).

    Each is decided by the PROD flow, or by the KNOTS default where the flow skips an item
    on purpose (a vulnerability without a CVSS, ``skipped``)."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        for subject, context in part:
            await decisions.request(session, point, subject, context, now=now())
    await runner.decide_pending(point)
    found: list[Decision] = []
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        for subject, _ in part:
            decided = await decisions.latest(session, point, subject)
            assert decided is not None
            assert decided.status is DecisionStatus.DECIDED or decided.fallback_reason in {
                FallbackReason.SKIPPED
            }, (point, decided.fallback_reason)
            found.append(decided)
    return found


def by_version(found: Decision, version: int) -> bool:
    """Decided by that PROD version, or fallen back after its run skipped the item."""
    if found.status is not DecisionStatus.DECIDED:
        return found.decided_by is None
    return found.decided_by is not None and found.decided_by.version == version


def thirds(
    items: Sequence[tuple[str, dict[str, JsonValue]]],
) -> list[Sequence[tuple[str, dict[str, JsonValue]]]]:
    size = -(-len(items) // SHADOW_BATCHES)
    return [items[start : start + size] for start in range(0, len(items), size)]


async def test_the_moved_decide_notebooks_shadow_their_flows_100_percent_same_and_promote(
    world: World,
) -> None:
    """Sync, test, deploy, TEST pipeline, scenarios, decision shadow and promotion of the
    9 moved Decide notebooks through the API's and the worker's own code; then the moved
    notebooks in PROD decide every input as the flows did.

    The tap is drained after each PROD batch, for the candidate's run on it. The candidates
    store nothing: every decision is PROD v1's, or the KNOTS default's where v1 skipped the
    item."""
    decisions.discover_specs()
    await today_and_moved(world)
    for flow_id in sorted(MOVED):
        await to_test(world, flow_id)
    shadows = {flow_id: await start_shadow(world, flow_id) for flow_id in sorted(MOVED)}

    flows = FlowRunner(world.sessions, world.repo.repository(), SandboxSettings())
    runner = decisions.DecisionRunner(flows)
    TAP.refreshed_at = None
    today: dict[str, list[JsonValue]] = {}
    for flow_id in sorted(MOVED):
        point = MOVED[flow_id][2]
        parts = thirds(inputs_of(flow_id))
        assert len(parts) == SHADOW_BATCHES, flow_id
        found: list[Decision] = []
        for part in parts:
            found += await decide(world.sessions, runner, point, part)
            await TAP.drain()
        assert all(by_version(d, 1) for d in found), flow_id
        assert any(d.status is DecisionStatus.DECIDED for d in found), flow_id
        today[flow_id] = [decision_view(d) for d in found]
    for flow_id in sorted(MOVED):
        await all_same(world, flow_id, shadows[flow_id])
    async with world.owner() as session:
        stored = set(await session.scalars(select(db.Decision.flow_version)))
    assert 1 in stored
    assert stored <= {None, 1}

    for flow_id in sorted(MOVED):
        await promote(world, flow_id, shadows[flow_id])
    for flow_id in sorted(MOVED):
        point = MOVED[flow_id][2]
        after: list[Decision] = []
        for part in thirds(inputs_of(flow_id)):
            after += await decide(world.sessions, runner, point, part)
        assert all(by_version(d, 2) for d in after), flow_id
        assert [decision_view(d) for d in after] == today[flow_id], flow_id
    async with world.owner() as session:
        runs = list(
            await session.scalars(
                select(db.FlowRun).where(
                    db.FlowRun.environment == RunEnvironment.PROD, db.FlowRun.version == 2
                )
            )
        )
    assert sorted({r.flow_id for r in runs}) == sorted(MOVED)
    assert all(r.status is FlowRunStatus.SUCCEEDED and r.rejected_count == 0 for r in runs)


def test_the_recorder_is_importable_as_the_child_run_imports_it() -> None:
    """``BOOTSTRAP`` imports this module by its package name from the tests folder."""
    sys.path.insert(0, str(TESTS))
    try:
        module = importlib.import_module("decision_flows.test_moved_notebooks")
    finally:
        sys.path.pop(0)
    assert hasattr(module, "Recorder")
