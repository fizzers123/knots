"""The test of `bronze-servicenow-cmdb-requests.ipynb` (NB-020): each query kind (`hosts`,
`service_instances`, `services`) fetches the declared request that answers it today, once,
with the query's params bound by the broker; the answer is every sealed item as it came,
cites the items it was made from (at most 64) and keeps the product's cut. Synthetic data
only."""

from pathlib import Path
from typing import Final

from knots import Json
from knots.testing import RequestsReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-servicenow-cmdb-requests.ipynb"
RECORDS: Final[list[Json]] = [{"syntheticId": "nb020-001"}, {"syntheticId": "nb020-002"}]


def test_hosts_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"result": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call("hosts", {"name": "LAPTOP-ZH-0412"})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_service_instances_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"result": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call("service_instances", {"service": "AA-1042"})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_services_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"result": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call("services", {"number": "AA-1107"})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_a_long_answer_cites_at_most_64_items_and_keeps_the_cut() -> None:
    many: list[Json] = [{"syntheticId": f"nb020-{n:03d}"} for n in range(70)]
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"result": list(many), "@knots.truncated": True}
    )
    done = replay.call("hosts", {"name": "LAPTOP-ZH-0412"})
    assert done.records == many
    assert done.refs == [item.id for item in done.items][:64]
    assert done.truncated is True
