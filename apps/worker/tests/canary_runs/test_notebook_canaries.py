"""NB-024: the canary round after a switch of a Bronze notebook version. A requests
notebook gets one ``request_answered`` canary query on a canary entity, through the
kernel host's tick (here a stand-in that answers as a kernel would, its fetches sealed by
the broker's writer); an intake notebook gets the flow canaries of its source. A failure
degrades the notebook version (``notebook.degraded``), an outage never does."""

import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from pydantic import JsonValue
from sqlalchemy import delete, select

from vibesoar_api.notebooks.content import NAMESPACES as API_NAMESPACES
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connectors_mock.examples import EXAMPLE_QUERIES
from vibesoar_contracts.connector_content import (
    AUDIT_DEGRADED,
    ConnectorRunStatus,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import CanaryTrigger
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_DEGRADED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_policy.testing import canary_lookalike
from vibesoar_worker.canary import connectors as canaries
from vibesoar_worker.canary.notebooks import (
    AUDIT_NOTEBOOK_CANARIES,
    NotebookCanaries,
    RequestOutcome,
    canary_query,
    canary_target,
    runtime_load,
    verify_stored,
)
from vibesoar_worker.connectors.notebooks import NAMESPACES
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.tick import (
    Code,
    TickAnswer,
    TickError,
    TickOutcome,
    TickRequest,
    TickStatus,
)

from .conftest import Sessions

ROOT: Final = Path(__file__).resolve().parents[4]
REQUESTS: Final = "detection/bronze-defender-endpoint-requests"
REQUESTS_STORAGE: Final = "detection--bronze-defender-endpoint-requests"
INTAKE: Final = "detection/bronze-defender-xdr"
INTAKE_STORAGE: Final = "detection--bronze-defender-xdr"
JUSTIFICATION: Final = "Read the machine timeline through the notebook (NB-024 canary test)."
CANARY_QUERIES: Final = {
    "active-directory": "directory.group_members",
    "citrix": "citrix.sessions",
    "defender-endpoint": "endpoint.alerts",
    "defender-office": "mail.message",
    "entra-id": "entra.risky_user",
    "fortinac": "nac.host",
    "tenable": "vuln.asset_vulnerabilities",
    "threat-intel": "intel.indicator",
}
"""The canary query kind of every requests notebook that has one; ``anyrun`` (a file
hash), ``fortigate`` (the demo firewall's rules and addresses), ``servicenow-cmdb`` (the
demo's service numbers), ``databricks-lakehouse`` (hunts) and ``taxii-cti`` (a collection
id, AN-032) take no canary entity."""
NO_CANARY: Final = frozenset(
    {
        "anyrun",
        "fortigate",
        "servicenow-cmdb",
        "databricks-lakehouse",
        "taxii-cti",
        "taxii-cti-publish",
    }
)
"""The requests notebooks without a canary query. ``taxii-cti-publish`` has none either:
its ``cti.status`` reads the status of KNOTS's own POST (AN-034)."""


def _compiled(source_id: str) -> tuple[dict[str, object], str]:
    compilation = read_directory(ROOT / "connectors" / source_id).compile()
    return json.loads(compilation.canonical_json), compilation.sha256


async def add_notebook(owner: Sessions, storage: str, source_id: str) -> uuid.UUID:
    """Version 1 of a Bronze notebook in PROD, as NB-015's baseline stores it."""
    compiled, digest = _compiled(source_id)
    now = datetime.now(UTC)
    row_id = uuid.uuid4()
    async with owner() as session, session.begin():
        await session.execute(
            delete(db.ConnectorVersion).where(db.ConnectorVersion.connector_id == storage)
        )
        session.add(
            db.ConnectorVersion(
                id=row_id,
                connector_id=storage,
                version=1,
                origin=ConnectorVersionOrigin.BASELINE,
                content_sha256="e" * 64,
                compiled=compiled,
                compiled_sha256=digest,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                contributor_ids=[],
                committed_at=now,
                synced_at=now,
                justification=JUSTIFICATION,
            )
        )
    return row_id


async def switch(owner: Sessions, event_type: str, notebook_id: str, version: int = 1) -> str:
    activation = str(uuid.uuid4())
    key = "toVersion" if event_type == AUDIT_NOTEBOOK_ROLLED_BACK else "version"
    async with owner() as session, session.begin():
        session.add(
            db.OutboxEvent(
                event_type=event_type,
                aggregate_type="notebook_version",
                aggregate_id=f"{notebook_id}:{version}",
                actor_id=None,
                payload={"notebookId": notebook_id, key: version, "activationId": activation},
            )
        )
    return activation


async def sealed_ids(sessions: Sessions, count: int) -> list[str]:
    """Items a requests notebook's fetch sealed (step ``request``), as the broker seals."""
    writer = BronzeSealWriter(sessions, item_id=signal_id)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        receipts, _ = await writer.write(
            session,
            SealContext("defender-endpoint", "query", BronzeStep.REQUEST, connector_version=1),
            [
                SealCandidate(
                    event_kind="record",
                    occurred_at=None,
                    size=40,
                    payload={"id": f"canary-alert-{uuid.uuid4()}", "severity": "low"},
                )
                for _ in range(count)
            ],
        )
    return [str(r.item_id) for r in receipts]


class Asker:
    """The kernel host's tick, as a requests kernel would answer it."""

    def __init__(self, outcome: TickOutcome | None) -> None:
        self.outcome = outcome
        self.asked: list[tuple[str, TickRequest]] = []

    async def __call__(self, kernel_id: str, request: TickRequest) -> TickOutcome | None:
        self.asked.append((kernel_id, request))
        return self.outcome


def answered(refs: Sequence[str], fetched: Sequence[str] | None = None) -> TickOutcome:
    record: dict[str, JsonValue] = {
        "id": "da-canary",
        "title": "KNOTS canary",
        "severity": "Low",
        "status": "New",
        "machineId": "canary-ws-01",
    }
    return TickOutcome(
        "requests:defender-endpoint",
        TickStatus.DONE,
        answer=TickAnswer(records=[record] if refs else [], refs=tuple(refs), truncated=False),
        fetched=tuple(refs if fetched is None else fetched),
    )


class Flows:
    """The flows of the source. While ``busy``, a canary of a flow of the source is still
    running (``FlowsBusy``)."""

    def __init__(self) -> None:
        self.started: list[tuple[str, CanaryTrigger]] = []
        self.busy = False

    async def __call__(self, connector_id: str, trigger: CanaryTrigger) -> list[str]:
        if self.busy:
            raise canaries.FlowsBusy(connector_id, ["defender-xdr"])
        self.started.append((connector_id, trigger))
        return [str(uuid.uuid4())]


async def events(owner: Sessions, event_type: str) -> list[db.OutboxEvent]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.event_type == event_type)
                .order_by(db.OutboxEvent.id)
            )
        )


async def status_of(owner: Sessions, storage: str) -> ConnectorVersionStatus:
    async with owner() as session:
        found = await session.scalar(
            select(db.ConnectorVersion.status).where(db.ConnectorVersion.connector_id == storage)
        )
    assert found is not None
    return found


@pytest.fixture
async def clean(owner: Sessions) -> Sessions:
    async with owner() as session, session.begin():
        await session.execute(
            delete(db.ConnectorVersion).where(db.ConnectorVersion.connector_id.contains("--"))
        )
    return owner


def test_the_namespaces_are_the_apis() -> None:
    assert dict(NAMESPACES) == dict(API_NAMESPACES)


def test_every_requests_notebook_has_a_canary_query_on_canary_entities_or_none() -> None:
    found: dict[str, str] = {}
    without: set[str] = set()
    for folder in sorted((ROOT / "connectors").iterdir()):
        if not (folder / "connector.yaml").is_file():
            continue
        compiled_data, digest = _compiled(folder.name)
        row = db.ConnectorVersion(compiled=compiled_data, compiled_sha256=digest)
        compiled = verify_stored(row, folder.name)
        assert compiled is not None, folder.name
        if compiled.connector is None or not compiled.connector.queries:
            continue
        query = canary_query(compiled, folder.name)
        if query is None:
            without.add(folder.name)
            continue
        kind, params = query
        found[folder.name] = kind.id
        example = EXAMPLE_QUERIES[(folder.name, kind.name)]
        assert params != example, "every demo entity is replaced"
        assert all(canary_target(v) for v in params.values() if isinstance(v, str))
    assert found == CANARY_QUERIES
    assert without == NO_CANARY
    assert canary_target("device:canary-ws-01")
    assert canary_target("198.51.100.250")
    assert not canary_target("jmeier")
    assert not canary_lookalike("device:laptop-zh-0412")


async def test_a_requests_notebook_promotion_runs_one_canary_query_that_passes(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_notebook(clean, REQUESTS_STORAGE, "defender-endpoint")
    activation = await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, REQUESTS)
    refs = await sealed_ids(sessions, 2)
    asker = Asker(answered(refs))
    flows = Flows()

    [result] = await NotebookCanaries(sessions, flows=flows, ask=asker).run_due()

    assert result.status is ConnectorRunStatus.PASSED
    [(kernel_id, request)] = asker.asked
    assert kernel_id == "requests:defender-endpoint"
    assert request.query is not None
    assert (request.query.kind, request.query.params) == (
        "alerts",
        {"deviceId": "device:canary-ws-01"},
    )
    [canary] = result.requests
    assert (canary.outcome, canary.records, canary.refs) == (
        RequestOutcome.REQUEST_ANSWERED,
        1,
        2,
    )
    assert flows.started == [], "a requests notebook has no flow canaries"
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert event.payload["activationId"] == activation
    assert event.payload["requests"] == [
        {
            "queryKind": "alerts",
            "outcome": "request_answered",
            "code": None,
            "records": 1,
            "refs": 2,
        }
    ]
    assert "canary-ws-01" not in json.dumps(event.payload), "no parameter in the round"
    assert await NotebookCanaries(sessions, ask=asker).run_due() == [], "one round per switch"
    assert await status_of(clean, REQUESTS_STORAGE) is ConnectorVersionStatus.IN_PROD


@pytest.mark.parametrize(
    ("outcome", "code"),
    [
        ("unsealed", "not_sealed"),
        ("unknown_ref", "answer_ref_unknown"),
        ("notebook_error", "budget_exhausted"),
        ("no_answer", "answer_missing"),
        ("invalid", "record_invalid"),
    ],
)
async def test_a_failing_canary_query_degrades_the_notebook_version(
    clean: Sessions, sessions: Sessions, outcome: str, code: str
) -> None:
    await add_notebook(clean, REQUESTS_STORAGE, "defender-endpoint")
    await switch(clean, AUDIT_NOTEBOOK_ROLLED_BACK, REQUESTS)
    sealed = await sealed_ids(sessions, 1)
    stranger = str(uuid.uuid4())
    ticks = {
        "unsealed": answered([stranger]),
        "unknown_ref": answered(sealed, fetched=[]),
        "notebook_error": TickOutcome(
            "requests:defender-endpoint",
            TickStatus.FAILED,
            error=TickError("NotebookRefused", 2, 4, "budget_exhausted"),
        ),
        "no_answer": TickOutcome("requests:defender-endpoint", TickStatus.DONE),
        "invalid": TickOutcome(
            "requests:defender-endpoint",
            TickStatus.DONE,
            answer=TickAnswer(records=[{"id": 7}], refs=tuple(sealed), truncated=False),
            fetched=tuple(sealed),
        ),
    }

    [result] = await NotebookCanaries(sessions, ask=Asker(ticks[outcome])).run_due()

    assert result.status is ConnectorRunStatus.FAILED
    assert (result.requests[0].outcome, result.requests[0].code) == (RequestOutcome.FAILED, code)
    assert result.degraded
    assert await status_of(clean, REQUESTS_STORAGE) is ConnectorVersionStatus.DEGRADED
    [degraded] = await events(clean, AUDIT_NOTEBOOK_DEGRADED)
    assert degraded.aggregate_id == f"{REQUESTS}:1"
    assert degraded.payload["source"] == "canary"
    assert degraded.payload["failedQueries"] == ["alerts"]
    assert degraded.payload["justification"] == JUSTIFICATION


async def test_the_products_own_not_found_of_the_canary_entity_passes(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_notebook(clean, REQUESTS_STORAGE, "defender-endpoint")
    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, REQUESTS)
    refused = TickOutcome(
        "requests:defender-endpoint",
        TickStatus.FAILED,
        error=TickError("Refused", 2, 4, "product_refused"),
    )

    [result] = await NotebookCanaries(sessions, ask=Asker(refused)).run_due()

    assert result.status is ConnectorRunStatus.PASSED
    assert (result.requests[0].outcome, result.requests[0].code) == (
        RequestOutcome.ENTITY_UNKNOWN,
        "product_refused",
    )
    assert not result.degraded


@pytest.mark.parametrize(
    "tick",
    [
        None,
        TickOutcome.not_run("requests:defender-endpoint", Code.KERNEL_UNAVAILABLE),
        TickOutcome.not_run("requests:defender-endpoint", Code.KERNEL_BUSY),
        TickOutcome(
            "requests:defender-endpoint",
            TickStatus.FAILED,
            error=TickError("Unavailable", 2, 4, "unavailable"),
        ),
    ],
)
async def test_a_canary_query_that_cannot_run_degrades_nothing(
    clean: Sessions, sessions: Sessions, tick: TickOutcome | None
) -> None:
    await add_notebook(clean, REQUESTS_STORAGE, "defender-endpoint")
    await switch(clean, AUDIT_NOTEBOOK_BASELINE_ACTIVATED, REQUESTS)

    [result] = await NotebookCanaries(sessions, ask=Asker(tick)).run_due()

    assert result.status is ConnectorRunStatus.ERROR
    assert result.requests[0].outcome is RequestOutcome.ERROR
    assert result.error in {"no_kernel_host", "kernel_unavailable", "kernel_busy", "unavailable"}
    assert not result.degraded
    assert await status_of(clean, REQUESTS_STORAGE) is ConnectorVersionStatus.IN_PROD
    assert await events(clean, AUDIT_NOTEBOOK_DEGRADED) == []


async def test_an_intake_notebook_round_waits_while_a_flow_canary_of_its_source_runs(
    clean: Sessions, sessions: Sessions
) -> None:
    """NB-026: the round never leaves a busy flow out; it waits for a later watch."""
    await add_notebook(clean, INTAKE_STORAGE, "defender-xdr")
    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, INTAKE)
    flows = Flows()
    flows.busy = True
    asker = Asker(None)
    assert await NotebookCanaries(sessions, flows=flows, ask=asker).run_due() == []
    assert await events(clean, AUDIT_NOTEBOOK_CANARIES) == [], "no round yet"

    flows.busy = False
    [promoted] = await NotebookCanaries(sessions, flows=flows, ask=asker).run_due()
    assert flows.started == [("defender-xdr", CanaryTrigger.PROMOTION)]
    assert len(promoted.flow_run_ids) == 1
    assert len(await events(clean, AUDIT_NOTEBOOK_CANARIES)) == 1


async def test_an_intake_notebook_switch_runs_the_flow_canaries_of_its_source(
    clean: Sessions, sessions: Sessions
) -> None:
    """The flow canary judges the notebook version: a failure degrades it, not the flow."""
    await add_notebook(clean, INTAKE_STORAGE, "defender-xdr")
    await switch(clean, AUDIT_NOTEBOOK_BASELINE_ACTIVATED, INTAKE)
    flows = Flows()
    asker = Asker(None)
    [baseline] = await NotebookCanaries(sessions, flows=flows, ask=asker).run_due()
    assert (baseline.status, baseline.flow_run_ids, flows.started) == (
        ConnectorRunStatus.PASSED,
        [],
        [],
    ), "after the baseline the flows' scheduled canaries run (as CN-024)"

    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, INTAKE)
    [promoted] = await NotebookCanaries(sessions, flows=flows, ask=asker).run_due()
    assert flows.started == [("defender-xdr", CanaryTrigger.PROMOTION)]
    assert asker.asked == [], "an intake notebook gets no canary query"
    [run_id] = promoted.flow_run_ids

    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        judged = await canaries.flow_run_round(session, uuid.UUID(run_id))
        assert judged is not None
        assert (judged.connector_id, judged.version) == (INTAKE_STORAGE, 1)
        assert run_id in await canaries.round_flow_run_ids(
            session, datetime(2026, 1, 1, tzinfo=UTC)
        )
        assert await canaries.degrade(
            session,
            judged.connector_id,
            judged.version,
            datetime.now(UTC),
            activation_id=judged.activation_id,
            flow_run_id=run_id,
        )
    assert await status_of(clean, INTAKE_STORAGE) is ConnectorVersionStatus.DEGRADED
    [degraded] = await events(clean, AUDIT_NOTEBOOK_DEGRADED)
    assert (degraded.payload["notebookId"], degraded.payload["canaryRunId"]) == (INTAKE, run_id)
    assert await events(clean, AUDIT_DEGRADED) == [], "no connector.degraded"


async def test_a_switch_whose_version_left_prod_gets_no_round(
    clean: Sessions, sessions: Sessions
) -> None:
    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, REQUESTS, version=4)
    assert await NotebookCanaries(sessions, ask=Asker(None)).run_due() == []
    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, "detection/silver-defender-xdr")
    due = await NotebookCanaries(sessions, ask=Asker(None)).due()
    assert [s.notebook_id for s in due] == [REQUESTS], "Bronze kinds only"


class Loads:
    """This worker's notebook runtime, as the round asks it."""

    def __init__(self, code: str | None) -> None:
        self.code = code
        self.asked: list[tuple[str, int]] = []

    def __call__(self, kernel_id: str, version: int) -> str | None:
        self.asked.append((kernel_id, version))
        return self.code


def later(minutes: float) -> Callable[[], datetime]:
    return lambda: datetime.now(UTC) + timedelta(minutes=minutes)


async def test_a_promoted_version_this_worker_refuses_fails_after_the_grace_and_is_degraded(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_notebook(clean, INTAKE_STORAGE, "defender-xdr")
    activation = await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, INTAKE)
    flows = Flows()
    loads = Loads("hash_mismatch")

    waiting = NotebookCanaries(sessions, flows=flows, ask=Asker(None), loads=loads)
    assert await waiting.run_due() == [], "within the grace the round waits"
    assert await events(clean, AUDIT_NOTEBOOK_CANARIES) == []
    assert loads.asked == [("intake:defender-xdr", 1)]

    rounds = NotebookCanaries(sessions, flows=flows, ask=Asker(None), loads=loads, now=later(6))
    [result] = await rounds.run_due()
    assert (result.status, result.error, result.degraded) == (
        ConnectorRunStatus.FAILED,
        "not_loaded:hash_mismatch",
        True,
    )
    assert flows.started == [], "no flow canary for a version that does not load"
    assert await status_of(clean, INTAKE_STORAGE) is ConnectorVersionStatus.DEGRADED
    [degraded] = await events(clean, AUDIT_NOTEBOOK_DEGRADED)
    assert (degraded.payload["notLoaded"], degraded.payload["source"]) == (
        "hash_mismatch",
        "canary",
    )
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert (event.payload["activationId"], event.payload["status"]) == (activation, "failed")
    assert event.payload["error"] == "not_loaded:hash_mismatch"
    assert await rounds.run_due() == [], "one round per switch"


async def test_a_switch_whose_record_stays_pending_fails_after_the_grace(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_notebook(clean, REQUESTS_STORAGE, "defender-endpoint")
    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, REQUESTS)
    asker = Asker(None)
    loads = Loads("record_pending")
    assert await NotebookCanaries(sessions, ask=asker, loads=loads, now=later(4)).run_due() == []
    [result] = await NotebookCanaries(sessions, ask=asker, loads=loads, now=later(6)).run_due()
    assert (result.status, result.error) == (
        ConnectorRunStatus.FAILED,
        "not_loaded:record_pending",
    )
    assert asker.asked == [], "no canary query for a version that does not load"
    assert await status_of(clean, REQUESTS_STORAGE) is ConnectorVersionStatus.DEGRADED


async def test_an_outage_while_the_version_is_loaded_stays_an_error(
    clean: Sessions, sessions: Sessions
) -> None:
    """LR-4 still holds: a loaded version whose product does not answer degrades nothing."""
    await add_notebook(clean, REQUESTS_STORAGE, "defender-endpoint")
    await switch(clean, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, REQUESTS)
    loads = Loads(None)
    [result] = await NotebookCanaries(
        sessions, ask=Asker(None), loads=loads, now=later(6)
    ).run_due()
    assert result.status is ConnectorRunStatus.ERROR
    assert not result.degraded
    assert await status_of(clean, REQUESTS_STORAGE) is ConnectorVersionStatus.IN_PROD
    assert await events(clean, AUDIT_NOTEBOOK_DEGRADED) == []


@dataclass
class FakeLoaded:
    version: int


@dataclass
class FakeRuntime:
    mode: str = "prod"
    loaded: dict[str, FakeLoaded] = field(default_factory=dict)
    refused: dict[str, str] = field(default_factory=dict)


def test_what_this_workers_runtime_says_about_a_version(monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesoar_worker.connectors import notebooks as runtime_module
    from vibesoar_worker.kernels import host as host_module

    runtime = FakeRuntime(loaded={"intake:defender-xdr": FakeLoaded(2)})
    monkeypatch.setattr(runtime_module, "current", lambda: runtime)
    monkeypatch.setattr(host_module, "current", lambda: object())
    assert runtime_load("intake:defender-xdr", 2) is None
    assert runtime_load("intake:defender-xdr", 3) == "other_version_running"
    runtime.refused["intake:sentinel"] = "record_pending"
    assert runtime_load("intake:sentinel", 1) == "record_pending"
    assert runtime_load("requests:tenable", 1) == "not_loaded"
    runtime.mode = "baseline"
    assert runtime_load("requests:tenable", 1) is None, "the shipped notebooks: not judged"
    runtime.mode = "prod"
    monkeypatch.setattr(host_module, "current", lambda: None)
    assert runtime_load("requests:tenable", 1) is None, "no kernel host: nothing polls it"
    monkeypatch.setattr(runtime_module, "current", lambda: None)
    assert runtime_load("requests:tenable", 1) is None
