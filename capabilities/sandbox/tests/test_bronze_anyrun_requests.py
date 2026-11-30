"""The test of `bronze-anyrun-requests.ipynb` (NB-020): each query kind (`analysis`) fetches
the declared request that answers it today, once, with the query's params bound by the
broker; the answer is every sealed item as it came, cites the items it was made from (at
most 64) and keeps the product's cut. Synthetic data only."""

from pathlib import Path
from typing import Final

from knots import Json
from knots.testing import RequestsReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-anyrun-requests.ipynb"
RECORDS: Final[list[Json]] = [{"syntheticId": "nb020-001"}, {"syntheticId": "nb020-002"}]


def test_analysis_fetches_query_and_answers_every_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"data": list(RECORDS), "@knots.truncated": False}
    )
    done = replay.call(
        "analysis", {"sha256": "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"}
    )
    assert [(call.name, dict(call.params)) for call in done.calls] == [("query", {})]
    assert done.records == RECORDS
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_a_long_answer_cites_at_most_64_items_and_keeps_the_cut() -> None:
    many: list[Json] = [{"syntheticId": f"nb020-{n:03d}"} for n in range(70)]
    replay = RequestsReplay.load(NOTEBOOK).answer(
        "query", {"data": list(many), "@knots.truncated": True}
    )
    done = replay.call(
        "analysis", {"sha256": "3b7d1e9a5c2f8046b1d7e3a9c5f2086b4d1e7a3c9f5b2068d4a1e7c3b9f50261"}
    )
    assert done.records == many
    assert done.refs == [item.id for item in done.items][:64]
    assert done.truncated is True
