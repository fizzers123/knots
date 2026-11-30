"""The test of `bronze-taxii-cti-requests.ipynb` (AN-032, ADR 0030 CT1): the query kinds
`objects` (`cti.objects`) and, from AN-034, `object` (`cti.object`, one id) fetch their
declared request once, with the query's params bound by the broker; the answer is every
sealed object as it came and cites the items it was made from (at most 64). Synthetic data
only."""

from pathlib import Path
from typing import Final

from knots import Json
from knots.testing import RequestsReplay

FOLDER: Final = Path(__file__).resolve().parents[1]
NOTEBOOK: Final = FOLDER / "bronze-taxii-cti-requests.ipynb"
COLLECTION: Final = "ebc76be2-9180-5b2d-810d-269de39a3b17"


def obj(n: int) -> Json:
    return {"type": "indicator", "id": f"indicator--00000000-0000-4000-8000-{n:012x}"}


def test_objects_fetches_its_request_and_answers_every_object() -> None:
    objects = [obj(1), obj(2)]
    replay = RequestsReplay.load(NOTEBOOK).answer("objects", {"more": False, "objects": objects})
    done = replay.call("objects", {"collectionId": COLLECTION})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("objects", {})]
    assert done.records == objects
    assert done.refs == [item.id for item in done.items]
    assert done.truncated is False


def test_a_long_answer_cites_at_most_64_objects() -> None:
    many = [obj(n) for n in range(70)]
    replay = RequestsReplay.load(NOTEBOOK).answer("objects", {"more": False, "objects": many})
    done = replay.call("objects", {"collectionId": COLLECTION})
    assert done.records == many
    assert done.refs == [item.id for item in done.items][:64]


def test_object_fetches_its_request_and_answers_the_one_object() -> None:
    """AN-034: the read-back of one id (``match[id]``, bound by the broker)."""
    replay = RequestsReplay.load(NOTEBOOK).answer("object", {"more": False, "objects": [obj(7)]})
    object_id = "indicator--00000000-0000-4000-8000-000000000007"
    done = replay.call("object", {"collectionId": COLLECTION, "objectId": object_id})
    assert [(call.name, dict(call.params)) for call in done.calls] == [("object", {})]
    assert done.records == [obj(7)]
    assert done.truncated is False
