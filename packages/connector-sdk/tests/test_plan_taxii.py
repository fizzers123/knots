"""The ``taxii`` paging strategy (ADR 0030 CT1, AN-030): the structural rules of a TAXII read,
the paging loop (``more``, the opaque ``next``, the cursor from ``X-TAXII-Date-Added-Last``)
and the media type of every page, against a fake server that behaves as the standard
allows and as OpenCTI did in the spike."""

from collections.abc import Callable
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk.plan import (
    MAX_PAGES,
    AuthScheme,
    AuthSpec,
    Effect,
    Envelope,
    LiteralPart,
    MediaType,
    Method,
    Paging,
    PagingStrategy,
    RequestSpec,
    ResponseSpec,
    TaxiiPage,
    TaxiiPager,
    TaxiiPagingError,
    TaxiiPagingRefusal,
    TaxiiRequest,
    Template,
    read_taxii_page,
    taxii_time,
)
from vibesoar_contracts.base import JsonValue

MEDIA = "application/taxii+json;version=2.1"
T0 = datetime(2026, 10, 27, 8, 0, tzinfo=UTC)


def at(minute: int) -> datetime:
    return T0.replace(minute=minute)


def header(minute: int) -> str:
    return taxii_time(at(minute))


def objects(count: int, start: int = 0) -> list[JsonValue]:
    return [
        {"type": "indicator", "id": f"indicator--00000000-0000-4000-8000-{n:012x}"}
        for n in range(start, start + count)
    ]


def taxii_request(**changes: object) -> RequestSpec:
    base: dict[str, object] = {
        "name": "objects",
        "effect": Effect.READ,
        "method": Method.GET,
        "path": Template(parts=(LiteralPart(text="/collections/c/objects/"),)),
        "response": ResponseSpec(envelope=Envelope(items_field="objects", next_link_field="next")),
        "paging": Paging(strategy=PagingStrategy.TAXII),
        "media_type": MediaType.TAXII,
    }
    return RequestSpec.model_validate({**base, **changes})


def test_a_taxii_read_is_valid() -> None:
    request = taxii_request()
    assert request.paging.strategy is PagingStrategy.TAXII
    assert PagingStrategy("taxii") is PagingStrategy.TAXII


@pytest.mark.parametrize(
    "changes",
    [
        {"effect": Effect.WRITE, "method": Method.POST},
        {"method": Method.POST},
        {"response": ResponseSpec(envelope=Envelope(items_field="value", next_link_field="next"))},
        {"response": ResponseSpec(envelope=Envelope(items_field="objects"))},
        {
            "response": ResponseSpec(
                envelope=Envelope(
                    items_field="objects", next_link_field="next", truncated_pointer="/more"
                )
            )
        },
        {"response": None},
        {"media_type": MediaType.JSON},
        {"query": {"next": Template(parts=(LiteralPart(text="x"),))}},
        {"query": {"added_after": Template(parts=(LiteralPart(text="2026"),))}},
    ],
)
def test_a_taxii_read_is_refused_otherwise(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="taxii"):
        taxii_request(**changes)


def test_the_media_type_stays_out_of_a_json_request_canonical_form() -> None:
    json_read = taxii_request(paging=Paging(), media_type=MediaType.JSON)
    assert "mediaType" not in json_read.model_dump(mode="json", by_alias=True)
    assert taxii_request().model_dump(mode="json", by_alias=True)["mediaType"] == "taxii"
    write = taxii_request(effect=Effect.WRITE, method=Method.POST, paging=Paging(), response=None)
    assert write.media_type is MediaType.TAXII


def test_only_a_taxii_read_carries_match_filters() -> None:
    match = {"match[type]": Template(parts=(LiteralPart(text="indicator,report"),))}
    assert set(taxii_request(query=match).query) == {"match[type]"}
    with pytest.raises(ValidationError, match="match"):
        taxii_request(query=match, paging=Paging(), media_type=MediaType.JSON)
    for key in ("match[]", "match[type", "filter[type]"):
        with pytest.raises(ValidationError):
            taxii_request(query={key: Template(parts=(LiteralPart(text="x"),))})


def test_taxii_paging_names_no_keys() -> None:
    with pytest.raises(ValidationError):
        Paging(strategy=PagingStrategy.TAXII, keep=("next",))
    with pytest.raises(ValidationError):
        Paging(strategy=PagingStrategy.TAXII, skip_param="skip", top_param="top")


def test_basic_auth_takes_a_slot_and_no_header() -> None:
    assert AuthSpec(scheme=AuthScheme.BASIC, slot="taxii-reader").scheme is AuthScheme.BASIC
    with pytest.raises(ValidationError):
        AuthSpec(scheme=AuthScheme.BASIC, slot="taxii-reader", header="X-Api-Key")


def test_a_page_with_charset_is_accepted() -> None:
    page = read_taxii_page(
        {"more": False, "objects": objects(2)},
        content_type="application/taxii+json;version=2.1;charset=utf-8",
        date_added_last=header(5),
    )
    assert len(page.objects) == 2
    assert page.date_added_last == at(5)


@pytest.mark.parametrize(
    "content_type", ["application/taxii+json;version=2.0", "application/json", None]
)
def test_a_page_of_another_version_or_type_is_refused(content_type: str | None) -> None:
    with pytest.raises(TaxiiPagingError) as error:
        read_taxii_page({"objects": []}, content_type=content_type, date_added_last=None)
    assert error.value.code is TaxiiPagingRefusal.MEDIA_TYPE_REFUSED


def test_an_empty_answer_is_an_empty_last_page() -> None:
    page = read_taxii_page(None, content_type=None, date_added_last=None)
    assert page.objects == []
    assert not page.more


@pytest.mark.parametrize(
    ("body", "added", "code"),
    [
        ({"objects": "x"}, None, TaxiiPagingRefusal.ENVELOPE_INVALID),
        ({"more": "yes"}, None, TaxiiPagingRefusal.ENVELOPE_INVALID),
        ([], None, TaxiiPagingRefusal.ENVELOPE_INVALID),
        ({"objects": objects(501)}, None, TaxiiPagingRefusal.PAGE_TOO_LARGE),
        ({"objects": []}, "yesterday", TaxiiPagingRefusal.DATE_ADDED_INVALID),
        ({"objects": []}, "2026-10-27T08:00:00", TaxiiPagingRefusal.DATE_ADDED_INVALID),
    ],
)
def test_a_broken_page_is_refused(
    body: JsonValue, added: str | None, code: TaxiiPagingRefusal
) -> None:
    with pytest.raises(TaxiiPagingError) as error:
        read_taxii_page(body, content_type=MEDIA, date_added_last=added)
    assert error.value.code is code


def test_a_page_longer_than_the_limit_is_refused() -> None:
    with pytest.raises(TaxiiPagingError) as error:
        read_taxii_page({"objects": objects(3)}, content_type=MEDIA, date_added_last=None, limit=2)
    assert error.value.code is TaxiiPagingRefusal.PAGE_TOO_LARGE


Server = Callable[[TaxiiRequest], tuple[JsonValue, str | None]]


def drain(server: Server, pager: TaxiiPager) -> tuple[list[JsonValue], list[TaxiiRequest]]:
    """What the broker does: send, read, ask the pager for the next request."""
    seen: list[TaxiiRequest] = []
    items: list[JsonValue] = []
    request: TaxiiRequest | None = pager.first()
    while request is not None:
        seen.append(request)
        body, added = server(request)
        page = read_taxii_page(body, content_type=MEDIA, date_added_last=added, limit=request.limit)
        items.extend(page.objects)
        request = pager.after(page)
    return items, seen


def test_more_true_then_false_follows_the_opaque_next_unchanged() -> None:
    def server(request: TaxiiRequest) -> tuple[JsonValue, str | None]:
        if request.next is None:
            return {"more": True, "next": "b3BhcXVlLTI=", "objects": objects(2)}, header(1)
        assert request.next == "b3BhcXVlLTI="
        return {"more": False, "objects": objects(1, 2)}, header(2)

    pager = TaxiiPager(added_after=T0, limit=2)
    items, seen = drain(server, pager)
    assert len(items) == 3
    assert [r.next for r in seen] == [None, "b3BhcXVlLTI="]
    assert all(r.added_after == T0 for r in seen)
    assert seen[1].query() == {
        "limit": "2",
        "added_after": "2026-10-27T08:00:00.000000Z",
        "next": "b3BhcXVlLTI=",
    }
    assert pager.cursor == at(2)
    assert pager.pages == 2


def test_more_false_on_the_first_page_ends_at_once() -> None:
    pager = TaxiiPager(added_after=None)
    items, seen = drain(lambda _r: ({"more": False, "objects": objects(4)}, header(9)), pager)
    assert len(items) == 4
    assert len(seen) == 1
    assert "added_after" not in seen[0].query()
    assert pager.cursor == at(9)


def test_a_missing_next_continues_after_the_date_added_last() -> None:
    def server(request: TaxiiRequest) -> tuple[JsonValue, str | None]:
        if request.added_after == T0:
            return {"more": True, "objects": objects(2)}, header(3)
        assert request.added_after == at(3)
        assert request.next is None
        return {"more": False, "objects": objects(1, 2)}, header(4)

    pager = TaxiiPager(added_after=T0, limit=2)
    items, seen = drain(server, pager)
    assert len(items) == 3
    assert [r.added_after for r in seen] == [T0, at(3)]
    assert pager.cursor == at(4)


def test_a_missing_next_without_a_date_added_stalls() -> None:
    pager = TaxiiPager(added_after=T0)
    with pytest.raises(TaxiiPagingError) as error:
        drain(lambda _r: ({"more": True, "objects": objects(1)}, None), pager)
    assert error.value.code is TaxiiPagingRefusal.PAGING_STALLED


def test_a_final_empty_page_after_a_full_page_ends_the_loop() -> None:
    """OpenCTI: the last full page still says ``more: true``; then an empty page says
    ``more: false`` (and carries no date)."""

    def server(request: TaxiiRequest) -> tuple[JsonValue, str | None]:
        if request.next is None:
            return {"more": True, "next": "cGFnZTI=", "objects": objects(3)}, header(7)
        return {"more": False, "objects": []}, None

    pager = TaxiiPager(added_after=T0, limit=3)
    items, seen = drain(server, pager)
    assert len(items) == 3
    assert len(seen) == 2
    assert pager.cursor == at(7)


def test_a_page_shorter_than_the_limit_with_more_true_is_not_the_end() -> None:
    """A server may cap ``limit`` silently: only ``more`` ends the loop."""
    tokens = iter(["cDI=", "cDM="])

    def server(request: TaxiiRequest) -> tuple[JsonValue, str | None]:
        if request.next == "cDM=":
            return {"more": False, "objects": objects(10, 200)}, header(12)
        return {"more": True, "next": next(tokens), "objects": objects(100)}, header(11)

    pager = TaxiiPager(added_after=None, limit=500)
    items, seen = drain(server, pager)
    assert len(items) == 210
    assert len(seen) == 3
    assert [r.next for r in seen] == [None, "cDI=", "cDM="]


def test_the_same_next_twice_stalls() -> None:
    pager = TaxiiPager(added_after=None)
    with pytest.raises(TaxiiPagingError) as error:
        drain(lambda _r: ({"more": True, "next": "c2FtZQ==", "objects": []}, None), pager)
    assert error.value.code is TaxiiPagingRefusal.PAGING_STALLED


def test_too_many_pages_is_refused() -> None:
    count = iter(range(1000))

    def server(_request: TaxiiRequest) -> tuple[JsonValue, str | None]:
        return {"more": True, "next": f"n{next(count)}", "objects": []}, None

    pager = TaxiiPager(added_after=None, max_pages=3)
    with pytest.raises(TaxiiPagingError) as error:
        drain(server, pager)
    assert error.value.code is TaxiiPagingRefusal.TOO_MANY_PAGES
    assert pager.pages == 3
    with pytest.raises(ValueError, match="max_pages"):
        TaxiiPager(added_after=None, max_pages=MAX_PAGES + 1)


def test_the_cursor_never_goes_back() -> None:
    pager = TaxiiPager(added_after=at(30))
    page = TaxiiPage(objects=[], more=False, next=None, date_added_last=at(10))
    assert pager.after(page) is None
    assert pager.cursor == at(30)


def test_the_taxii_time_is_utc_with_microseconds() -> None:
    from datetime import timedelta, timezone

    zurich = datetime(2026, 10, 27, 9, 0, 0, 123000, tzinfo=timezone(timedelta(hours=1)))
    assert taxii_time(zurich) == "2026-10-27T08:00:00.123000Z"
    assert repr(TaxiiPager(added_after=None)) == "TaxiiPager(pages=0)"
