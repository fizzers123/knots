"""Ticks through the host (ND5, ND8, NB-014): what each kind may do, what the host checks
again whatever the SDK checked, and what comes back. Real kernels, a stand-in port."""

import pytest
from knots.protocol import TickOperation
from pydantic import JsonValue

from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.spec import KernelSpec, SpecError
from vibesoar_worker.kernels.tick import (
    Code,
    Fetched,
    JsonObject,
    PortRefusedError,
    Query,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

from .conftest import (
    MARKER,
    HostFactory,
    PagePort,
    gold,
    intake,
    needs_sandbox,
    notebook,
    requests_kernel,
)

pytestmark = needs_sandbox

SINCE = "2026-11-06T09:00:00+00:00"
EVENTS = TickRequest(TickOperation.EVENTS, since=SINCE)

INTAKE_CODE = """import knots

items = knots.fetch("alerts", since=knots.cursor())
for item in items:
    try:
        item["data"]["severity"] = "low"
    except TypeError:
        pass
    else:
        raise AssertionError("an item changed")
if items:
    knots.advance(items[-1]["record"]["occurredAt"])
"""


async def started(make_host: HostFactory, spec: KernelSpec, port: TickPort) -> KernelHost:
    host = make_host(spec, ports=lambda _s, _r: port)
    await host.start()
    return host


async def test_an_intake_tick_fetches_every_page_and_proposes_the_cursor(
    make_host: HostFactory,
) -> None:
    port = PagePort(count=500)
    host = await started(make_host, intake("defender-xdr", INTAKE_CODE), port)
    outcome = await host.tick("intake:defender-xdr", EVENTS)
    assert outcome.status is TickStatus.DONE, outcome
    assert port.fetches == [("alerts", {"since": SINCE})]
    assert len(outcome.fetched) == 500
    assert outcome.advanced == port.advanced[-1]
    assert outcome.number == 1
    assert outcome.port == {"fetches": 1}
    again = await host.tick("intake:defender-xdr", EVENTS)
    assert again.number == 2


async def test_a_requests_tick_answers_citing_what_it_fetched(make_host: HostFactory) -> None:
    code = """import knots

q = knots.request()
items = knots.fetch("alerts")
knots.answer([{"n": len(items), "kind": q.kind}], items[:2], truncated=items.truncated)
"""
    host = await started(make_host, requests_kernel("defender-office", code), PagePort(count=4))
    outcome = await host.tick(
        "requests:defender-office",
        TickRequest(TickOperation.QUERY, query=Query("alerts", {"top": 5})),
    )
    assert outcome.status is TickStatus.DONE, outcome
    assert outcome.answer is not None
    assert outcome.answer.records == [{"n": 4, "kind": "alerts"}]
    assert outcome.answer.refs == outcome.fetched[:2]


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (
            "import knots\nknots.request()\n",
            "answer_missing",
        ),
        (
            "import knots\nknots.request()\nknots.answer([], ['not-fetched'])\n",
            "answer_ref_unknown",
        ),
        (
            "import knots\nknots.request()\nknots.answer([], [])\nknots.answer([], [])\n",
            "answer_repeated",
        ),
    ],
)
async def test_a_requests_tick_without_a_valid_answer_fails(
    make_host: HostFactory, code: str, error: str
) -> None:
    host = await started(make_host, requests_kernel("threat-intel", code), PagePort())
    outcome = await host.tick(
        "requests:threat-intel", TickRequest(TickOperation.QUERY, query=Query("alerts"))
    )
    assert outcome.status is TickStatus.FAILED
    assert outcome.error is not None
    assert outcome.error.code == error


RAW_CALL = """import knots
from knots import _backend
from knots.protocol import Op

backend = _backend.current()
try:
    backend._notebook_call(Op.{op}, {message})
except BaseException:
    pass  # the notebook swallows the refusal: the host fails the tick anyway
"""


@pytest.mark.parametrize(
    ("op", "message", "code"),
    [
        ("FETCH", '{"op": "fetch", "name": "users", "params": {}}', "request_undeclared"),
        (
            "ANSWER",
            '{"op": "answer", "records": [], "refs": [], "truncated": False}',
            "not_in_this_kind",
        ),
        (
            "EMIT_RECORD",
            '{"op": "emit_record", "dataset": "gold.detection.alerts", "record": {}, "item": None}',
            "not_in_this_kind",
        ),
    ],
)
async def test_the_host_checks_again_what_the_sdk_checked(
    make_host: HostFactory, op: str, message: str, code: str
) -> None:
    """A tampered SDK reaches the host: the host refuses and fails the tick itself."""
    port = PagePort()
    host = await started(
        make_host, intake("fortianalyzer", RAW_CALL.format(op=op, message=message)), port
    )
    outcome = await host.tick("intake:fortianalyzer", EVENTS)
    assert outcome.status is TickStatus.FAILED
    assert outcome.error is not None
    assert (outcome.error.type, outcome.error.code) == ("NotebookRefused", code)
    assert port.fetches == []


async def test_a_seal_failure_fails_the_tick_even_if_the_notebook_catches_it(
    make_host: HostFactory,
) -> None:
    class Failing(PagePort):
        async def fetch(self, name: str, params: JsonObject) -> Fetched:
            raise PortRefusedError("seal_failed")

    code = "import knots\ntry:\n    knots.fetch('alerts')\nexcept BaseException:\n    pass\n"
    host = await started(make_host, intake("sentinel", code), Failing())
    outcome = await host.tick("intake:sentinel", EVENTS)
    assert outcome.status is TickStatus.FAILED
    assert outcome.error is not None
    assert outcome.error.code == "seal_failed"
    assert outcome.fetched == ()


async def test_a_broker_outage_is_the_notebooks_to_handle(make_host: HostFactory) -> None:
    class Down(PagePort):
        async def fetch(self, name: str, params: JsonObject) -> Fetched:
            raise PortRefusedError("unavailable")

    code = (
        "import knots\nfrom knots.connector import Unavailable\n"
        "try:\n    knots.fetch('alerts')\nexcept Unavailable:\n    pass\n"
    )
    host = await started(make_host, intake("dlp-gateway", code), Down())
    outcome = await host.tick("intake:dlp-gateway", EVENTS)
    assert outcome.status is TickStatus.DONE


async def test_a_tick_has_a_budget_of_fetches(make_host: HostFactory) -> None:
    code = "import knots\nfor _ in range(101):\n    knots.fetch('alerts')\n"
    port = PagePort(count=1)
    host = await started(make_host, intake("report-phishing", code), port)
    outcome = await host.tick("intake:report-phishing", EVENTS)
    assert outcome.status is TickStatus.FAILED
    assert outcome.error is not None
    assert outcome.error.code == "budget_exhausted"
    assert len(port.fetches) == 100
    next_tick_with_its_own_budget = await host.tick("intake:report-phishing", EVENTS)
    assert next_tick_with_its_own_budget.error is not None
    assert len(port.fetches) == 200


async def test_an_error_summary_names_the_cell_and_line_never_the_value(
    make_host: HostFactory,
) -> None:
    code = f"secret = {MARKER!r}\nraise ValueError(secret)\n"
    host = await started(make_host, intake("entra-id-protection", "x = 1\n", code), PagePort())
    outcome = await host.tick("intake:entra-id-protection", EVENTS)
    assert outcome.status is TickStatus.FAILED
    assert outcome.error is not None
    assert outcome.error.to_json() == {
        "type": "ValueError",
        "cell": 1,
        "line": 2,
        "code": "notebook_error",
    }
    assert MARKER not in str(outcome.to_json())


async def test_gold_reads_its_inputs_and_emits_its_outputs(make_host: HostFactory) -> None:
    code = """import knots

for record in knots.read("silver.cloud_sign_ins"):
    knots.emit("gold.detection.alerts", {"n": record["n"]})
"""
    port = PagePort()
    host = await started(make_host, gold("detection", code), port)
    outcome = await host.tick("gold:detection", TickRequest(TickOperation.SCHEDULE))
    assert outcome.status is TickStatus.DONE, outcome
    assert port.emitted == [("gold.detection.alerts", {"n": n}) for n in range(3)]


@pytest.mark.parametrize(
    ("kernel_id", "request_"),
    [
        ("intake:defender-xdr", TickRequest(TickOperation.QUERY, query=Query("alerts"))),
        ("requests:defender-xdr", EVENTS),
        ("gold:detection", EVENTS),
    ],
)
async def test_a_tick_of_another_kind_is_refused(
    make_host: HostFactory, kernel_id: str, request_: TickRequest
) -> None:
    host = make_host(intake("defender-xdr"), requests_kernel("defender-xdr"), gold("detection"))
    await host.start()
    outcome = await host.tick(kernel_id, request_)
    assert (outcome.status, outcome.code) == (TickStatus.NOT_RUN, Code.OPERATION_REFUSED)


async def test_a_kernel_outside_the_catalog_is_stopped(make_host: HostFactory) -> None:
    host = make_host()
    await host.start()
    outcome = await host.tick("intake:defender-xdr", EVENTS)
    assert outcome.code is Code.KERNEL_STOPPED


def test_a_notebook_that_is_not_a_kernel_notebook_is_no_spec() -> None:
    meta: JsonObject = {"kind": "silver", "capability": "detection", "source": "sentinel"}
    with pytest.raises(SpecError):
        KernelSpec(
            notebook_id="detection/silver-sentinel", version=1, notebook=notebook(meta, "x = 1\n")
        )
    bad_name: JsonObject = {
        "kind": "bronze_intake",
        "capability": "detection",
        "source": "sentinel",
    }
    with pytest.raises(SpecError):
        KernelSpec(notebook_id="detection/gold", version=1, notebook=notebook(bad_name, "x = 1\n"))


def test_an_outcome_round_trips_as_a_kernel_call_answer() -> None:
    outcome = TickOutcome.not_run("intake:sentinel", Code.TICK_TIMEOUT, 1.5)
    wire: JsonValue = outcome.to_json()
    assert TickOutcome.from_json("intake:sentinel", wire) == outcome
    request = TickRequest(TickOperation.QUERY, query=Query("user", {"userId": "user:a"}))
    assert TickRequest.from_json(request.to_json()) == request
    with pytest.raises(ValueError, match="names its query"):
        TickRequest.from_json({"operation": "query"})
