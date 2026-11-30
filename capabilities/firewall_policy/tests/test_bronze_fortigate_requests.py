"""The test of `bronze-fortigate-requests.ipynb` (NB-020): each query kind (`address_objects`,
`policies_matching`, `policy`, `traffic_log`) fetches the declared request that answers it
today, once, with the query's params bound by the broker; the answer is every sealed item as
it came, cites the items it was made from (at most 64) and keeps the product's cut.
Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import Json
from knots.testing import RequestsReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-fortigate-requests.ipynb"
RECORDS: Final[list[Json]] = [{"syntheticId": "nb020-001"}, {"syntheticId": "nb020-002"}]


def test_address_objects_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"results": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call("address_objects", {})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_policies_matching_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"results": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call(
        "policies_matching", {"srcIp": "192.0.2.45", "dstIp": "198.51.100.20", "port": 445}
    )
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_policy_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"results": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call("policy", {"ruleId": "firewall_rule:fw-zh-01-88"})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_traffic_log_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"results": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call("traffic_log", {"srcIp": "192.0.2.45"})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_a_long_answer_cites_at_most_64_items_and_keeps_the_cut() -> None:
    many: list[Json] = [{"syntheticId": f"nb020-{n:03d}"} for n in range(70)]
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"results": list(many), "@knots.truncated": True}
    )
    done = replay.call("address_objects", {})
    assert done.records == many
    assert done.refs == [item.id for item in done.items][:64]
    assert done.truncated is True
