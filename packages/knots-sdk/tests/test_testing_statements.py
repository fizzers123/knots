"""A replayed fetch of a SQL statement's answer (``paging.strategy: statement_chunks``,
LY-032) reads its rows as the broker does: named by the manifest's columns, every next
chunk followed, the manifest's cut kept."""

import pytest
from knots._json import Json, JsonObject
from knots.connector import Refused, Unavailable
from knots.items import thaw
from knots.testing import Answers

STATEMENT: JsonObject = {
    "effect": "read",
    "method": "POST",
    "path": "/api/2.0/sql/statements",
    "paging": {"strategy": "statement_chunks"},
}
LINK = "/api/2.0/sql/statements/s1/result/chunks/1"


def answers() -> Answers:
    return Answers("databricks-lakehouse", {"statements": STATEMENT}, None)


def chunk(rows: list[Json], *, more: bool) -> JsonObject:
    page: JsonObject = {"data_array": rows}
    if more:
        page["next_chunk_internal_link"] = LINK
    return page


def first(rows: list[Json], *, more: bool = False, truncated: bool = False) -> JsonObject:
    return {
        "manifest": {
            "schema": {"columns": [{"name": "user"}, {"name": "ip"}]},
            "truncated": truncated,
        },
        "result": chunk(rows, more=more),
    }


def test_rows_are_named_by_the_columns_and_every_chunk_is_followed() -> None:
    replay = answers()
    replay.answer("statements", first([["a.muster", "192.0.2.10"]], more=True))
    replay.answer("statements", chunk([["b.beispiel", "198.51.100.7"]], more=False))
    fetched = replay.fetch("statements", {})
    assert [thaw(item.data) for item in fetched] == [
        {"user": "a.muster", "ip": "192.0.2.10"},
        {"user": "b.beispiel", "ip": "198.51.100.7"},
    ]
    assert {item.request for item in fetched} == {"statements"}
    assert not fetched.truncated
    assert len(replay.calls) == 1


def test_the_manifest_cut_is_kept() -> None:
    replay = answers()
    replay.answer("statements", first([["a.muster", "192.0.2.10"]], truncated=True))
    assert replay.fetch("statements", {}).truncated


def test_an_empty_result_has_no_items() -> None:
    replay = answers()
    replay.answer("statements", {"manifest": {"schema": {"columns": [{"name": "user"}]}}})
    assert len(replay.fetch("statements", {})) == 0


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"result": {"data_array": []}},
        {"manifest": {"schema": {"columns": []}}},
        {"manifest": {"schema": {"columns": [{"name": "user"}, {"name": "user"}]}}},
        {"manifest": {"schema": {"columns": [{"name": "user"}, {"title": "ip"}]}}},
        first([["a.muster"]]),
        first(["a.muster"]),
        {**first([]), "result": {"data_array": "rows"}},
        {**first([]), "result": "rows"},
    ],
)
def test_a_page_of_another_shape_is_envelope_invalid(body: Json) -> None:
    replay = answers()
    replay.answer("statements", body)
    with pytest.raises(Refused, match="envelope_invalid"):
        replay.fetch("statements", {})


def test_a_failed_chunk_raises_the_broker_error() -> None:
    replay = answers()
    replay.answer("statements", first([["a.muster", "192.0.2.10"]], more=True))
    replay.fail("statements", "unavailable")
    with pytest.raises(Unavailable):
        replay.fetch("statements", {})


def test_a_failed_first_page_raises_the_broker_error() -> None:
    replay = answers()
    replay.fail("statements", "unavailable")
    with pytest.raises(Unavailable):
        replay.fetch("statements", {})


def test_a_statement_that_never_ends_is_too_many_pages() -> None:
    replay = answers()
    replay.answer("statements", first([], more=True))
    for _ in range(250):
        replay.answer("statements", chunk([], more=True))
    with pytest.raises(Refused, match="too_many_pages"):
        replay.fetch("statements", {})
