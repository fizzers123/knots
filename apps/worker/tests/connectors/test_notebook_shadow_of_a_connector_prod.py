"""NB-025: the first Bronze notebooks of a source shadow the connector definition they
replace. While PROD is still the source's connector definition, every read of the block
the intake notebook replaces (``ActiveConnector``, whoever calls it) is a PROD tick for
the intake candidate, and every connector query is answered again by the requests
candidate, whose records are compared item by item; when PROD is a notebook its own tick
reaches the candidate and nothing counts twice. Synthetic data only."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import JsonValue

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_contracts.connector_content import ConnectorShadowKind
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.shadow import (
    NotebookReadCandidate,
    ReadCandidate,
    ReadCounts,
    RequestCandidate,
    RunKey,
    ShadowRecorder,
    ShadowSettings,
    compare_records,
)

NOW = datetime(2026, 11, 7, 9, 0, tzinfo=UTC)
SINCE = NOW - timedelta(hours=6)
SOURCE = "defender-xdr"
TI = "threat-intel"
Record = dict[str, JsonValue]


def event(n: int) -> ConnectorEvent:
    return ConnectorEvent(
        id=f"alert-{n:04d}",
        kind="alert",
        occurred_at=NOW - timedelta(minutes=n + 1),
        entity_ids=["device:laptop-zh-0412"],
        payload={"severity": "high", "n": n},
    )


PROD = [event(n) for n in range(5)]
ANSWER: list[Record] = [
    {"id": "ioc-1", "indicator": "203.0.113.47", "verdict": "malicious"},
    {"id": "ioc-2", "indicator": "c2.example", "verdict": "suspicious"},
]


@dataclass
class Reader:
    """The intake candidate's kernel, as a stand-in."""

    events: list[ConnectorEvent] = field(default_factory=lambda: list(PROD))
    calls: int = 0

    async def read_events(self, since: datetime) -> Sequence[ConnectorEvent]:
        self.calls += 1
        return list(self.events)

    async def read_inventory(self) -> Sequence[InventoryItem]:
        self.calls += 1
        return []


@dataclass
class Answerer:
    """The requests candidate's kernel, as a stand-in that also answers with records."""

    records: list[Record] = field(default_factory=lambda: [dict(r) for r in ANSWER])
    calls: list[tuple[str, dict[str, JsonValue]]] = field(default_factory=list)

    async def answer(self, kind: str, params: Mapping[str, JsonValue]) -> Mapping[str, str]:
        return {}

    async def answer_records(
        self, kind: str, params: Mapping[str, JsonValue]
    ) -> Sequence[Mapping[str, JsonValue]]:
        self.calls.append((kind, dict(params)))
        return [dict(r) for r in self.records]


@dataclass
class RefsOnly:
    """A requests candidate that cannot answer with records: never compared."""

    calls: int = 0

    async def answer(self, kind: str, params: Mapping[str, JsonValue]) -> Mapping[str, str]:
        self.calls += 1
        return {}


@dataclass
class CandidateConnector:
    """A connector candidate's source (CN-021), as a stand-in: reads only."""

    calls: int = 0

    async def describe(self) -> ConnectorDescription:
        raise NotImplementedError

    async def health(self) -> HealthReport:
        raise NotImplementedError

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        self.calls += 1
        return list(PROD)

    async def fetch_inventory(self) -> list[InventoryItem]:
        raise NotImplementedError

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        raise NotImplementedError

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        raise NotImplementedError


def recorder() -> ShadowRecorder:
    return ShadowRecorder(ShadowSettings.model_validate({"timeout_seconds": 5.0}))


def notebook_candidate(reader: Reader) -> NotebookReadCandidate:
    return NotebookReadCandidate(
        SOURCE, "detection/bronze-defender-xdr", uuid4(), 2, uuid4(), reader
    )


def request_candidate(answerer: Answerer | RefsOnly) -> RequestCandidate:
    return RequestCandidate(
        TI, "detection/bronze-threat-intel-requests", uuid4(), 2, uuid4(), answerer
    )


def connector_candidate(connector: CandidateConnector) -> ReadCandidate:
    return ReadCandidate(SOURCE, uuid4(), 2, uuid4(), connector)


def key(candidate: NotebookReadCandidate | RequestCandidate | ReadCandidate) -> RunKey:
    return (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.READ)


def counts(found: ShadowRecorder) -> dict[RunKey, ReadCounts]:
    """The counts since the last flush (``pending`` hands them over once)."""
    reads, plans = found.pending()
    assert not plans
    return reads


async def test_an_intake_candidate_shadows_a_connector_prod_to_its_threshold() -> None:
    """At most a quarter more reads, and the window closes at its threshold (K7)."""
    found = recorder()
    reader = Reader()
    candidate = notebook_candidate(reader)
    found.set_notebook_candidates({SOURCE: candidate}, {})
    started: list[bool] = []
    for _ in range(4 * found.settings.min_polls):
        started.append(
            found.after_connector_read(SOURCE, "events", SINCE, NOW, PROD, replaced=True)
        )
        await found.drain()
    assert started == [False, False, False, True] * found.settings.min_polls
    assert reader.calls == found.settings.min_polls
    done = counts(found)[key(candidate)]
    assert done.polls == found.settings.min_polls
    assert (done.same, done.changed, done.new, done.missing, done.errors) == (
        5 * found.settings.min_polls,
        0,
        0,
        0,
        0,
    )


async def test_a_read_of_another_block_is_no_tick_of_the_intake_candidate() -> None:
    """A source-backed product's connector block (detection's read) is not what its intake
    notebook replaces."""
    found = recorder()
    reader = Reader()
    found.set_notebook_candidates({SOURCE: notebook_candidate(reader)}, {})
    for _ in range(8):
        assert not found.after_connector_read(SOURCE, "events", SINCE, NOW, PROD, replaced=False)
    await found.drain()
    assert reader.calls == 0
    assert counts(found) == {}


async def test_the_module_hook_hands_the_connector_read_to_the_candidate() -> None:
    found = recorder()
    reader = Reader()
    candidate = notebook_candidate(reader)
    found.set_notebook_candidates({SOURCE: candidate}, {})
    shadow.install(found)
    try:
        for _ in range(4):
            shadow.after_connector_read(SOURCE, "events", SINCE, NOW, PROD, replaced=True)
        await found.drain()
    finally:
        shadow.install(None)
    assert reader.calls == 1
    assert counts(found)[key(candidate)].polls == 1
    assert shadow.after_connector_read(SOURCE, "events", SINCE, NOW, PROD, replaced=True) is False


async def test_a_connector_candidate_behaves_as_before() -> None:
    """The intake's ``after_read`` shadows a connector candidate as before and never ticks a
    notebook candidate: the connector read already did."""
    found = recorder()
    connector = CandidateConnector()
    reader = Reader()
    candidate = connector_candidate(connector)
    found.set_candidates({SOURCE: candidate}, {})
    found.set_notebook_candidates({SOURCE: notebook_candidate(reader)}, {})
    started = []
    for _ in range(8):
        started.append(found.after_read(SOURCE, SINCE, NOW, PROD))
        await found.drain()
    assert started == [False, False, False, True] * 2
    assert (connector.calls, reader.calls) == (2, 0)
    pending = counts(found)
    assert set(pending) == {key(candidate)}
    assert pending[key(candidate)].polls == 2


async def test_one_connector_read_counts_once_for_each_candidate() -> None:
    """The intake reads through the connector (one tick for the notebook candidate) and
    hands the same read to ``after_read`` (one poll for a connector candidate)."""
    found = recorder()
    connector = CandidateConnector()
    reader = Reader()
    read = connector_candidate(connector)
    notebook = notebook_candidate(reader)
    found.set_candidates({SOURCE: read}, {})
    found.set_notebook_candidates({SOURCE: notebook}, {})
    for _ in range(8):
        found.after_connector_read(SOURCE, "events", SINCE, NOW, PROD, replaced=True)
        found.after_read(SOURCE, SINCE, NOW, PROD)
        await found.drain()
    assert (connector.calls, reader.calls) == (2, 2)
    pending = counts(found)
    assert (pending[key(read)].polls, pending[key(notebook)].polls) == (2, 2)


async def test_a_notebook_prod_is_never_counted_twice() -> None:
    """A notebook in PROD ticks ``after_tick`` itself and never reads through the
    connector; the intake's hook ``after_read`` of the same read adds nothing."""
    found = recorder()
    reader = Reader()
    candidate = notebook_candidate(reader)
    found.set_notebook_candidates({SOURCE: candidate}, {})
    for _ in range(4 * found.settings.min_polls):
        found.after_tick(SOURCE, "events", SINCE, NOW, PROD)
        found.after_read(SOURCE, SINCE, NOW, PROD)
        await found.drain()
    assert reader.calls == found.settings.min_polls
    assert counts(found)[key(candidate)].polls == found.settings.min_polls


async def test_a_requests_candidate_answers_a_connector_query_to_its_threshold() -> None:
    """The candidate answers only the query PROD made, with PROD's params, and sends no
    other request."""
    found = recorder()
    answerer = Answerer()
    candidate = request_candidate(answerer)
    found.set_notebook_candidates({}, {TI: candidate})
    params: dict[str, JsonValue] = {"indicator": "203.0.113.47"}
    started = []
    for _ in range(4 * found.settings.min_polls):
        started.append(found.after_connector_query(TI, "indicator", params, ANSWER))
        await found.drain()
    assert started == [False, False, False, True] * found.settings.min_polls
    assert answerer.calls == [("indicator", params)] * found.settings.min_polls
    done = counts(found)[key(candidate)]
    assert done.polls == found.settings.min_polls
    assert (done.same, done.changed, done.new, done.missing, done.errors) == (
        2 * found.settings.min_polls,
        0,
        0,
        0,
        0,
    )


async def test_a_differing_answer_counts_against_the_shadow() -> None:
    found = recorder()
    answerer = Answerer(records=[{"id": "ioc-1", "indicator": "203.0.113.47", "verdict": "x"}])
    candidate = request_candidate(answerer)
    found.set_notebook_candidates({}, {TI: candidate})
    for _ in range(4):
        found.after_connector_query(TI, "indicator", {"indicator": "203.0.113.47"}, ANSWER)
        await found.drain()
    done = counts(found)[key(candidate)]
    assert (done.polls, done.same, done.changed, done.missing, done.new) == (1, 0, 1, 1, 0)
    assert done.changed_fields == {"verdict"}


async def test_a_candidate_error_is_no_compared_poll() -> None:
    found = recorder()

    class Broken(Answerer):
        async def answer_records(
            self, kind: str, params: Mapping[str, JsonValue]
        ) -> Sequence[Mapping[str, JsonValue]]:
            raise RuntimeError("candidate broke")

    candidate = request_candidate(Broken())
    found.set_notebook_candidates({}, {TI: candidate})
    for _ in range(4):
        found.after_connector_query(TI, "indicator", {}, ANSWER)
        await found.drain()
    done = counts(found)[key(candidate)]
    assert (done.polls, done.errors) == (0, 1)


async def test_a_candidate_without_records_and_no_candidate_compare_nothing() -> None:
    """Without a recorder installed, the module hook compares nothing either."""
    found = recorder()
    refs = RefsOnly()
    found.set_notebook_candidates({}, {TI: request_candidate(refs)})
    for _ in range(8):
        assert not found.after_connector_query(TI, "indicator", {}, ANSWER)
    assert refs.calls == 0
    assert not recorder().after_connector_query(TI, "indicator", {}, ANSWER)
    assert shadow.after_connector_query(TI, "indicator", {}, ANSWER) is False


@pytest.mark.parametrize(
    ("candidate", "expected"),
    [
        (ANSWER, (2, 0, 0, 0)),
        pytest.param(list(reversed(ANSWER)), (2, 0, 0, 0), id="the-order-is-not-the-record"),
        (ANSWER[:1], (1, 0, 0, 1)),
        ([*ANSWER, {"id": "ioc-3", "indicator": "198.51.100.9"}], (2, 0, 1, 0)),
        ([{"indicator": "203.0.113.47"}, ANSWER[1]], (1, 0, 1, 1)),
    ],
)
def test_records_compare_item_by_item(
    candidate: list[Record], expected: tuple[int, int, int, int]
) -> None:
    found = compare_records(ANSWER, candidate)
    assert (found.same, found.changed, found.new, found.missing) == expected
