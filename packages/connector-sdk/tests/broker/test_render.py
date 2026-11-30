"""Rendering (CG3, CG4): the closed filter set, paths below the base path, the header
allowlist, inputs only."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from vibesoar_connector_sdk.broker import BrokerRefusal, Inputs
from vibesoar_connector_sdk.broker.render import (
    RenderRefused,
    Value,
    apply_filter,
    check_path,
    header_allowed,
    render_body,
    render_header,
    render_path,
    render_text,
    set_pointer,
)
from vibesoar_connector_sdk.plan import Filter, LiteralList

from .conftest import tpl

AT = datetime(2026, 10, 28, 9, 0, 1, 250000, tzinfo=UTC)


def code(error: pytest.ExceptionInfo[RenderRefused]) -> BrokerRefusal:
    return error.value.code


def test_the_filters() -> None:
    assert apply_filter(AT, Filter.ISO8601) == AT.isoformat()
    zurich = AT.astimezone(timezone(timedelta(hours=1)))
    assert apply_filter(zurich, Filter.ODATA_DATETIME) == "2026-10-28T09:00:01.250000Z"
    assert apply_filter("O'Brien", Filter.ODATA_STRING) == "'O''Brien'"
    assert apply_filter("device:laptop-zh-0412", Filter.ENTITY_KEY) == "laptop-zh-0412"
    assert apply_filter("a b/c", Filter.SEGMENT) == "a%20b%2Fc"
    assert apply_filter(500, Filter.QUERY) == "500"
    assert apply_filter(True, Filter.QUERY) == "true"
    assert apply_filter({"a": [1]}, Filter.JSON) == {"a": [1]}
    not_the_cursors_own_time = "2026-10-28"
    naive = datetime(2026, 1, 1)
    refused: tuple[tuple[Value, Filter], ...] = (
        (not_the_cursors_own_time, Filter.ISO8601),
        (naive, Filter.ISO8601),
        (5, Filter.ODATA_STRING),
        ("no-colon", Filter.ENTITY_KEY),
        (True, Filter.SEGMENT),
        ({"a": 1}, Filter.SEGMENT),
    )
    for value, name in refused:
        with pytest.raises(RenderRefused) as caught:
            apply_filter(value, name)
        assert code(caught) is BrokerRefusal.INPUT_REFUSED


def test_query_and_header_texts() -> None:
    inputs = Inputs(cursor_since=AT, page_size=500, query_kind="device")
    assert render_text(tpl("{{ cursor.since | iso8601 }}"), inputs) == AT.isoformat()
    assert render_text(tpl("{{ page.size }}"), inputs) == "500"
    template = tpl("createdDateTime ge {{ cursor.since | odata_datetime }}")
    assert render_text(template, inputs) == "createdDateTime ge 2026-10-28T09:00:01.250000Z"


def test_a_placeholder_without_an_input_is_refused() -> None:
    for template in ("{{ cursor.since | iso8601 }}", "{{ params.deviceIds | json }}", "{{ x }}"):
        with pytest.raises(RenderRefused) as caught:
            render_text(tpl(template), Inputs())
        assert code(caught) is BrokerRefusal.INPUT_REFUSED
    a_list_where_a_scalar_belongs = Inputs(params={"ids": ["a"]})
    with pytest.raises(RenderRefused):
        render_text(tpl("{{ params.ids }}"), a_list_where_a_scalar_belongs)


@pytest.mark.parametrize("value", ["..", ".", "a/b", "a\\b", "%2e%2e", "%2F", "x\ny", ""])
def test_a_rendered_segment_cannot_leave_its_place(value: str) -> None:
    template = tpl("/machines/{{ machineId | segment }}/isolate")
    with pytest.raises(RenderRefused) as caught:
        render_path(template, "/mde/api", Inputs(declared={"machineId": value}))
    assert code(caught) is BrokerRefusal.PATH_REFUSED


def test_a_good_segment_renders() -> None:
    template = tpl("/machines/{{ machineId | segment }}/isolate")
    machine = "a" * 40
    path = render_path(template, "/mde/api", Inputs(declared={"machineId": machine}))
    assert path == f"/mde/api/machines/{machine}/isolate"
    action = tpl("/actions/{{ action.id | segment }}")
    assert render_path(action, "/mde/api", Inputs(action_id="endpoint.isolate")) == (
        "/mde/api/actions/endpoint.isolate"
    )


@pytest.mark.parametrize(
    "path",
    [
        "/mde/api/../admin",
        "/mde/api/./x",
        "/mde/api//x",
        "/mde/api/x%2e%2e",
        "/mde/api/x%2F",
        "/mde/api/x%5C",
        "/mde/api/x%252e",
        "/mde/api/user@evil.example",
        "/mde/api/x?y=1",
        "/mde/api/x#frag",
        "/mde/api/http://evil.example",
        "/mde/apix",
        "/other/api",
        "mde/api/x",
        "/mde/api/é",
        "/mde/api/x y",
    ],
)
def test_a_path_must_stay_below_the_base_path(path: str) -> None:
    with pytest.raises(RenderRefused) as caught:
        check_path(path, "/mde/api")
    assert code(caught) is BrokerRefusal.PATH_REFUSED


def test_the_base_path_itself_and_the_root_are_paths() -> None:
    assert check_path("/mde/api", "/mde/api") == "/mde/api"
    assert check_path("/health", "") == "/health"


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "Cookie",
        "Host",
        "Proxy-Authorization",
        "Forwarded",
        "X-Forwarded-For",
        "x-forwarded-host",
        "Idempotency-Key",
        "User-Agent",
        "Content-Length",
    ],
)
def test_headers_outside_the_allowlist_are_refused(name: str) -> None:
    assert not header_allowed(name)
    with pytest.raises(RenderRefused) as caught:
        render_header(name, tpl("x"), Inputs())
    assert code(caught) is BrokerRefusal.HEADER_REFUSED


def test_allowed_headers_and_their_values() -> None:
    inputs = Inputs(instance={"tenant": "prod"})
    assert render_header("X-Mock-World-Tenant", tpl("{{ instance.tenant }}"), inputs) == "prod"
    assert render_header("Accept", tpl("application/json"), inputs) == "application/json"
    for name, value in (("Accept", "text/html"), ("Content-Type", "text/plain")):
        with pytest.raises(RenderRefused):
            render_header(name, tpl(value), inputs)
    header_injection_through_an_input = Inputs(instance={"tenant": "a\r\nB: c"})
    with pytest.raises(RenderRefused) as caught:
        render_header("X-Tenant", tpl("{{ instance.tenant }}"), header_injection_through_an_input)
    assert code(caught) is BrokerRefusal.HEADER_REFUSED


def test_a_body_keeps_json_types_and_copies_its_inputs() -> None:
    """The broker's ``dryRun`` flag, set on the rendered body, never reaches the run's params."""
    params: dict[str, object] = {"deviceIds": ["device:a"], "comment": "c"}
    inputs = Inputs(params={"deviceIds": ["device:a"], "comment": "c"}, action_params_type="X")
    body = render_body(
        {
            "parameters": tpl("{{ params | json }}"),
            "parametersType": tpl("{{ action.paramsType }}"),
        },
        inputs,
    )
    assert body == {"parameters": params, "parametersType": "X"}
    whole = render_body(tpl("{{ params | json }}"), inputs)
    set_pointer(whole, "/dryRun", True)
    assert inputs.params == params
    assert render_body(tpl("n={{ params.comment }}"), inputs) == "n=c"


def test_a_fixed_list_is_sent_as_a_json_array() -> None:
    """FT-021: a body field that is a list of strings in content is a JSON array on the
    wire, next to rendered fields; nothing in it is rendered."""
    body = render_body(
        {
            "fields": LiteralList(items=("alertId", "riskScore")),
            "limit": tpl("{{ page.size }}"),
        },
        Inputs(page_size=50),
    )
    assert body == {"fields": ["alertId", "riskScore"], "limit": 50}


def test_set_pointer_needs_an_object_body() -> None:
    assert set_pointer({}, "/a/b", 1) == {"a": {"b": 1}}
    with pytest.raises(RenderRefused):
        set_pointer([1], "/a", True)
    with pytest.raises(RenderRefused):
        set_pointer({"a": 1}, "/a/b", True)
