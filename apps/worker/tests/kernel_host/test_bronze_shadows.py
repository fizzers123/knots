"""NB-023: read and request shadows of Bronze notebook candidates in real sandboxed kernels,
on the mock world, the reads counted at the product (K7: at most 25 % more).

PROD runs in NB-014's kernel host (the PROD port seals with step ``intake`` or
``request``, as NB-021's will); the candidate runs in its own kernel
(:class:`~vibesoar_worker.kernels.shadow.ShadowKernel`), its fetches sealed with step
``shadow`` and compared by id, never delivered."""

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

import pytest
from knots.protocol import TickOperation
from prometheus_client import REGISTRY

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.broker.seal import Sealer
from vibesoar_contracts.connector_content import ConnectorShadowKind
from vibesoar_contracts.layers import BronzeStep
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.shadow import ReadCounts, ShadowRecorder, ShadowSettings
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.shadow import (
    CandidateSpec,
    NotebookShadows,
    SealingPort,
    ShadowKernel,
    observe_requests,
)
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import Query, TickOutcome, TickPort, TickRequest, TickStatus

from .conftest import Clock, HostFactory, fast_settings, needs_sandbox
from .shadow_support import (
    FILTERED,
    GRAPH_RECORD,
    LOWER_BOUND,
    NOW,
    REQUESTS_CODE,
    SINCE,
    MemorySink,
    Notebook,
    Product,
    broker_for,
    native_world,
    write_folder,
)

pytestmark = needs_sandbox

XDR = "defender-xdr"
FORTIGATE = "fortigate"
EVENTS = TickRequest(TickOperation.EVENTS, since=SINCE.isoformat())
ADDRESSES = TickRequest(TickOperation.QUERY, query=Query("address_objects", {}))


@dataclass
class Rig:
    """PROD in a kernel host, the candidates in their own kernels, one product."""

    product: Product
    secrets_file: Path
    prod: Notebook
    host: KernelHost
    recorder: ShadowRecorder
    shadows: NotebookShadows
    sink: MemorySink
    ports: list[SealingPort] = field(default_factory=list)

    def candidate(self, notebook: Notebook, version: int = 2) -> CandidateSpec:
        return CandidateSpec(uuid4(), uuid4(), notebook.spec(version), notebook.compiled)

    async def tick(self, request: TickRequest = EVENTS) -> TickOutcome:
        outcome = await self.host.tick(self.prod.spec(1).kernel_id, request, timeout=60)
        assert outcome.status is TickStatus.DONE, outcome
        return outcome

    async def intake_tick(self) -> list[ConnectorEvent]:
        """One PROD tick and the intake's hook with what it delivered."""
        await self.tick()
        events = self.ports[-1].events
        shadow.after_tick(XDR, "events", SINCE, NOW, events)
        await self.recorder.drain()
        return events

    async def query(self) -> TickOutcome:
        """One PROD call and the host's observer."""
        spec = self.prod.spec(1)
        outcome = await self.tick(ADDRESSES)
        observe_requests(spec, ADDRESSES, outcome)
        await self.recorder.drain()
        return outcome

    def counts(self, candidate: CandidateSpec) -> ReadCounts:
        reads, plans = self.recorder.pending()
        assert not plans
        key = (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.READ)
        assert set(reads) == {key}
        return reads[key]


@pytest.fixture
async def rigs(tmp_path: Path, make_host: HostFactory) -> AsyncIterator[list[Rig]]:
    made: list[Rig] = []
    yield made
    for rig in made:
        await rig.shadows.aclose()
    shadow.install(None)


async def start(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory, prod: Notebook, step: BronzeStep
) -> Rig:
    product, secrets_file = native_world(tmp_path)
    sink = MemorySink()
    recorder = ShadowRecorder(ShadowSettings(timeout_seconds=60.0))
    shadow.install(recorder)
    ports: list[SealingPort] = []
    broker = broker_for(prod.compiled, secrets_file, product, read_only=False)

    def port(_spec: KernelSpec, request: TickRequest) -> TickPort:
        found = SealingPort(prod.compiled, broker, Sealer(sink), request, step=step)
        ports.append(found)
        return found

    host = make_host(prod.spec(1), ports=port)
    await host.start()
    shadows = NotebookShadows(
        recorder,
        brokers=lambda compiled, _proven: broker_for(
            compiled, secrets_file, product, read_only=True
        ),
        sink=sink,
        settings=fast_settings(),
    )
    rig = Rig(product, secrets_file, prod, host, recorder, shadows, sink, ports)
    rigs.append(rig)
    return rig


def failed_ticks() -> float:
    found = REGISTRY.get_sample_value(
        "knots_shadow_ticks_total", {"kind": "intake", "outcome": "failed"}
    )
    return found or 0.0


async def intake_rig(rigs: list[Rig], tmp_path: Path, make_host: HostFactory) -> Rig:
    prod = write_folder(tmp_path / "prod", XDR)["bronze-defender-xdr"]
    return await start(rigs, tmp_path, make_host, prod, BronzeStep.INTAKE)


async def test_an_unchanged_candidate_is_all_same_and_the_product_sees_a_quarter_more_reads(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    """Before the candidate PROD ticks alone. The candidate runs on every 4th PROD tick:
    exactly 25 % more reads, 100 % same, and its items are sealed with step ``shadow``,
    never delivered."""
    rig = await intake_rig(rigs, tmp_path, make_host)
    prod_alone = await rig.intake_tick()
    pages = rig.product.reads("/alerts_v2")
    assert prod_alone
    same = write_folder(tmp_path / "candidate", XDR)["bronze-defender-xdr"]
    candidate = rig.candidate(same)
    await rig.shadows.set_candidates([candidate])
    before = rig.product.reads("/alerts_v2")
    for _ in range(12):
        items = await rig.intake_tick()
    reads = rig.product.reads("/alerts_v2") - before
    assert pages >= 1
    assert reads == (12 + 3) * pages
    done = rig.counts(candidate)
    compared = [e for e in items if e.occurred_at < NOW]
    assert compared
    assert done.polls == 3
    assert done.same == 3 * len(compared)
    assert (done.changed, done.new, done.missing, done.errors) == (0, 0, 0, 0)
    steps = rig.sink.steps()
    assert steps["shadow"] == 3 * len(items)
    assert steps["intake"] == 13 * len(items)


async def test_a_candidate_with_an_added_filter_reports_missing(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    rig = await intake_rig(rigs, tmp_path, make_host)
    narrower = write_folder(
        tmp_path / "candidate",
        XDR,
        edit={"alerts_v2": FILTERED},
        record={"alerts_v2": GRAPH_RECORD},
    )["bronze-defender-xdr"]
    candidate = rig.candidate(narrower)
    await rig.shadows.set_candidates([candidate])
    for _ in range(4):
        items = await rig.intake_tick()
    done = rig.counts(candidate)
    dropped = [e for e in items if e.occurred_at < LOWER_BOUND]
    kept = [e for e in items if LOWER_BOUND <= e.occurred_at < NOW]
    assert dropped
    assert kept
    assert done.polls == 1
    assert done.missing == len(dropped)
    assert (done.same, done.changed, done.new, done.errors) == (len(kept), 0, 0, 0)


async def test_a_candidate_error_is_counted_and_the_prod_tick_runs_as_always(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    """PROD reads and delivers as always while the candidate fails."""
    rig = await intake_rig(rigs, tmp_path, make_host)
    broken = write_folder(
        tmp_path / "candidate",
        XDR,
        intake_code='import knots\n\nknots.tick()\nraise RuntimeError("broken candidate")\n',
    )["bronze-defender-xdr"]
    ahead = write_folder(
        tmp_path / "ahead",
        XDR,
        intake_code=(
            "import knots\n\n"
            'knots.fetch("alerts_v2", since=knots.cursor())\n'
            'knots.advance("2099-01-01T00:00:00+00:00")\n'
        ),
    )["bronze-defender-xdr"]
    for notebook in (broken, ahead):
        candidate = rig.candidate(notebook)
        await rig.shadows.set_candidates([candidate])
        failed = failed_ticks()
        for _ in range(4):
            assert await rig.intake_tick()
        done = rig.counts(candidate)
        assert (done.polls, done.errors) == (0, 1)
        assert failed_ticks() == failed + 1


async def test_the_candidate_runs_in_a_kernel_of_its_own_and_stops_with_its_shadow(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    """The candidate's kernel takes no lease and no host slot. When the candidate leaves
    TEST its kernel stops, and PROD's is untouched."""
    rig = await intake_rig(rigs, tmp_path, make_host)
    same = write_folder(tmp_path / "candidate", XDR)["bronze-defender-xdr"]
    candidate = rig.candidate(same)
    await rig.shadows.set_candidates([candidate])
    for _ in range(4):
        await rig.intake_tick()
    runtime = rig.shadows.runtime(candidate.version_id)
    assert runtime is not None
    prod_pid = rig.host.pid("intake:defender-xdr")
    candidate_pid = runtime.kernel.pid
    assert candidate_pid is not None
    assert prod_pid is not None
    assert candidate_pid != prod_pid
    assert rig.host.kernel_ids() == ["intake:defender-xdr"]
    await rig.shadows.set_candidates([])
    assert rig.shadows.runtime(candidate.version_id) is None
    assert not runtime.kernel.running
    assert rig.recorder.notebook_read_candidate(XDR) is None
    assert rig.host.pid("intake:defender-xdr") == prod_pid


async def test_a_candidate_broker_that_could_write_never_runs(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    rig = await intake_rig(rigs, tmp_path, make_host)
    writer = NotebookShadows(
        rig.recorder,
        brokers=lambda c, _proven: broker_for(c, rig.secrets_file, rig.product, read_only=False),
        sink=rig.sink,
        settings=fast_settings(),
    )
    same = write_folder(tmp_path / "candidate", XDR)["bronze-defender-xdr"]
    candidate = rig.candidate(same)
    await writer.set_candidates([candidate])
    assert writer.runtime(candidate.version_id) is None
    assert rig.recorder.notebook_read_candidate(XDR) is None
    await writer.aclose()


async def requests_rig(rigs: list[Rig], tmp_path: Path, make_host: HostFactory) -> Rig:
    prod = write_folder(tmp_path / "prod", FORTIGATE)["bronze-fortigate-requests"]
    return await start(rigs, tmp_path, make_host, prod, BronzeStep.REQUEST)


@pytest.mark.parametrize(("limit", "missing"), [(64, 0), (2, 3)])
async def test_the_request_shadow_answers_every_fourth_call_and_is_never_returned(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory, limit: int, missing: int
) -> None:
    """The candidate answers every 4th call: a quarter more sends. The caller gets PROD's
    answers, never the candidate's."""
    rig = await requests_rig(rigs, tmp_path, make_host)
    first = await rig.query()
    assert first.answer is not None
    cited = len(first.answer.refs)
    assert cited == 5
    calls = rig.product.reads("/address_objects")
    candidate = rig.candidate(
        write_folder(
            tmp_path / "candidate",
            FORTIGATE,
            requests_code=REQUESTS_CODE.format(request="query", limit=limit),
        )["bronze-fortigate-requests"]
    )
    await rig.shadows.set_candidates([candidate])
    before = rig.product.reads("/address_objects")
    answers = [await rig.query() for _ in range(8)]
    sent = rig.product.reads("/address_objects") - before
    assert sent == (8 + 2) * calls
    for outcome in answers:
        assert outcome.answer is not None
        assert len(outcome.answer.refs) == cited
    done = rig.counts(candidate)
    assert done.polls == 2
    assert done.missing == 2 * missing
    assert (done.same, done.new, done.changed, done.errors) == (2 * (cited - missing), 0, 0, 0)
    assert rig.sink.steps()["shadow"] == 2 * cited


async def test_an_inventory_tick_is_shadowed_by_entity_id(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    prod = write_folder(tmp_path / "prod", FORTIGATE)["bronze-fortigate"]
    rig = await start(rigs, tmp_path, make_host, prod, BronzeStep.INTAKE)
    same = write_folder(tmp_path / "candidate", FORTIGATE)["bronze-fortigate"]
    candidate = rig.candidate(same)
    await rig.shadows.set_candidates([candidate])
    inventory = TickRequest(TickOperation.INVENTORY)
    for _ in range(4):
        await rig.tick(inventory)
        items = rig.ports[-1].inventory
        shadow.after_tick(FORTIGATE, "inventory", None, NOW, items)
        await rig.recorder.drain()
    assert items
    done = rig.counts(candidate)
    assert (done.polls, done.same, done.changed, done.new, done.missing) == (
        1,
        len(items),
        0,
        0,
        0,
    )


def running(kernel: ShadowKernel) -> bool:
    return kernel.running


async def test_an_idle_candidate_kernel_stops_and_starts_again_at_its_next_tick(
    rigs: list[Rig], tmp_path: Path, make_host: HostFactory
) -> None:
    rig = await intake_rig(rigs, tmp_path, make_host)
    clock = Clock()
    shadows = NotebookShadows(
        rig.recorder,
        brokers=lambda c, _proven: broker_for(c, rig.secrets_file, rig.product, read_only=True),
        sink=rig.sink,
        settings=fast_settings(idle_minutes=1),
        clock=clock,
    )
    rig.shadows = shadows
    candidate = rig.candidate(write_folder(tmp_path / "candidate", XDR)["bronze-defender-xdr"])
    await shadows.set_candidates([candidate])
    runtime = shadows.runtime(candidate.version_id)
    assert runtime is not None
    for _ in range(4):
        await rig.intake_tick()
    assert running(runtime.kernel)
    await shadows.sweep()
    not_idle_yet = running(runtime.kernel)
    assert not_idle_yet
    clock.advance(61)
    await shadows.sweep()
    assert not running(runtime.kernel)
    for _ in range(4):
        await rig.intake_tick()
    assert runtime.kernel.ticks == 2
    assert rig.counts(candidate).polls == 2
