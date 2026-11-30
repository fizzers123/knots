"""The test of `bronze-databricks-lakehouse-requests.ipynb` (NB-020): each query kind (`hunt`,
`peer_baseline`) fetches the declared request that answers it today, once, with the query's
params bound by the broker; the answer is every sealed item as it came, cites the items it
was made from (at most 64) and keeps the product's cut. Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import Json
from knots.testing import RequestsReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-databricks-lakehouse-requests.ipynb"
RECORDS: Final[list[Json]] = [{"syntheticId": "nb020-001"}, {"syntheticId": "nb020-002"}]
ROWS: Final[list[Json]] = [["nb020-001"], ["nb020-002"]]


def test_hunt_fetches_hunt_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "hunt",
        {
            "data_array": list(RECORDS),
            "manifest": {"schema": {"columns": [{"name": "syntheticId"}]}, "truncated": False},
            "result": {"chunk_index": 0, "data_array": list(ROWS)},
        },
    )
    done = replay.call(
        "hunt",
        {
            "templateId": "sign_ins_of_user",
            "entityId": "user:jmeier",
            "since": "2026-05-10T00:00:00Z",
            "until": "2026-11-06T00:00:00Z",
        },
    )
    assert [(call.name, dict(call.params)) for call in done.calls] == [("hunt", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_peer_baseline_fetches_peer_baseline_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "peer_baseline",
        {
            "data_array": list(RECORDS),
            "manifest": {"schema": {"columns": [{"name": "syntheticId"}]}, "truncated": False},
            "result": {"chunk_index": 0, "data_array": list(ROWS)},
        },
    )
    done = replay.call(
        "peer_baseline",
        {"peerGroupId": "group:gg-zh-finance", "since": "2026-05-01", "until": "2026-11-01"},
    )
    assert [(call.name, dict(call.params)) for call in done.calls] == [("peer_baseline", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_a_long_answer_cites_at_most_64_items_and_keeps_the_cut() -> None:
    many: list[Json] = [{"syntheticId": f"nb020-{n:03d}"} for n in range(70)]
    many_rows: list[Json] = [[f"nb020-{n:03d}"] for n in range(70)]
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "hunt",
        {
            "data_array": list(many),
            "manifest": {"schema": {"columns": [{"name": "syntheticId"}]}, "truncated": True},
            "result": {"chunk_index": 0, "data_array": list(many_rows)},
        },
    )
    done = replay.call(
        "hunt",
        {
            "templateId": "sign_ins_of_user",
            "entityId": "user:jmeier",
            "since": "2026-05-10T00:00:00Z",
            "until": "2026-11-06T00:00:00Z",
        },
    )
    assert done.records == many
    assert done.refs == [item.id for item in done.items][:64]
    assert done.truncated is True
