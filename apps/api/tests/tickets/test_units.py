"""Pure units: SLA due times, clock rules, cursors, transition targets."""

import base64
import json
from datetime import UTC, datetime

import pytest

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.tickets.mutations import transition_targets
from vibesoar_api.tickets.pagination import Position, decode_cursor, encode_cursor
from vibesoar_api.tickets.sla import due_at, is_breached, parse_targets, plan, stops_clock
from vibesoar_contracts.enums import SortOrder, TicketSort, TicketType
from vibesoar_contracts.tickets import SlaTarget

WORKING = SlaTarget(name="resolution", minutes=1440 * 3, business_hours=True)


@pytest.mark.parametrize(
    ("start", "expected"),
    [
        pytest.param(
            datetime(2026, 10, 26, 9, tzinfo=UTC),
            datetime(2026, 10, 29, 9, tzinfo=UTC),
            id="monday_10_00_zurich_is_due_three_whole_working_days_later_on_thursday",
        ),
        pytest.param(
            datetime(2026, 10, 30, 9, tzinfo=UTC),
            datetime(2026, 11, 4, 9, tzinfo=UTC),
            id="friday_the_weekend_does_not_count",
        ),
        pytest.param(
            datetime(2026, 10, 31, 12, tzinfo=UTC),
            datetime(2026, 11, 4, 23, tzinfo=UTC),
            id="saturday_the_clock_starts_on_monday_00_00_zurich",
        ),
    ],
)
def test_working_day_targets(start: datetime, expected: datetime) -> None:
    """On a Saturday the clock starts on Monday 00:00 Zurich, Sunday 23:00 UTC."""
    assert due_at(start, WORKING) == expected


def test_working_days_across_the_dst_change() -> None:
    """Friday 2026-10-23 10:00 CEST; DST ends on Sunday 25 October; due on Tuesday 28,
    10:00 CET."""
    start = datetime(2026, 10, 23, 8, tzinfo=UTC)
    assert due_at(start, WORKING) == datetime(2026, 10, 28, 9, tzinfo=UTC)


def test_calendar_targets_ignore_weekends() -> None:
    target = SlaTarget(name="containment", minutes=60)
    assert due_at(datetime(2026, 10, 31, 12, tzinfo=UTC), target) == datetime(
        2026, 10, 31, 13, tzinfo=UTC
    )


def test_plan_orders_clocks_by_due_time() -> None:
    clocks = plan(
        datetime(2026, 10, 30, 9, tzinfo=UTC),
        [WORKING, SlaTarget(name="containment", minutes=60)],
    )
    assert [c.name for c in clocks] == ["containment", "resolution"]


def test_both_storage_shapes_parse() -> None:
    listed = parse_targets({"targets": [{"name": "containment", "minutes": 60}]})
    mapped = parse_targets(
        {"containment": 60, "resolution": {"minutes": 10, "businessHours": True}}
    )
    assert listed == [SlaTarget(name="containment", minutes=60)]
    assert mapped[1] == SlaTarget(name="resolution", minutes=10, business_hours=True)


@pytest.mark.parametrize(
    "raw",
    [{}, {"containment": "soon"}, {"containment": 0}, {"targets": []}, {"Bad Name": 5}],
)
def test_malformed_targets_are_rejected(raw: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="unsupported"):
        parse_targets(raw)


def test_clock_rules() -> None:
    assert stops_clock("containment", "contained", "new")
    assert not stops_clock("containment", "in_progress", "new")
    assert stops_clock("resolution", "implemented", "open")
    assert stops_clock("analyst-review", "in_progress", "new")
    assert not stops_clock("analyst-review", "new", "new")


def test_breach_rules() -> None:
    due = datetime(2026, 10, 30, 10, tzinfo=UTC)
    early = datetime(2026, 10, 30, 9, tzinfo=UTC)
    late = datetime(2026, 10, 30, 11, tzinfo=UTC)
    assert not is_breached(due, None, stored=False, now=early)
    assert is_breached(due, None, stored=False, now=late)
    assert not is_breached(due, early, stored=False, now=late)
    assert is_breached(due, late, stored=False, now=late)
    assert is_breached(due, early, stored=True, now=early)


CURSOR_POSITIONS = [
    Position(
        TicketSort.CREATED_AT,
        SortOrder.DESC,
        datetime(2026, 10, 30, 9, tzinfo=UTC),
        "SEC-INC-50001",
    ),
    Position(TicketSort.UPDATED_AT, SortOrder.ASC, None, "SEC-INC-50001"),
    Position(TicketSort.DUE_AT, SortOrder.DESC, datetime(2026, 11, 1, tzinfo=UTC), "SEC-VUL-1001"),
    Position(TicketSort.PRIORITY, SortOrder.DESC, 4, "SEC-INC-50001"),
    Position(TicketSort.STATE, SortOrder.ASC, "in_progress", "SEC-INC-50001"),
    Position(TicketSort.ID, SortOrder.ASC, "SEC-INC-50001", "SEC-INC-50001"),
    Position(TicketSort.TITLE, SortOrder.ASC, "Malware on LAPTOP-ZH-0412", "SEC-INC-48213"),
    Position(TicketSort.TYPE, SortOrder.DESC, "security_exception", "SEC-EXC-48600"),
    Position(TicketSort.ASSIGNMENT_GROUP_ID, SortOrder.ASC, "soc-l2", "SEC-INC-48213"),
    Position(TicketSort.ASSIGNEE_ID, SortOrder.ASC, "rkeller", "SEC-INC-48213"),
    Position(TicketSort.ASSIGNEE_ID, SortOrder.DESC, None, "SEC-INC-48213"),
]


@pytest.mark.parametrize("position", CURSOR_POSITIONS)
def test_cursor_round_trip(position: Position) -> None:
    cursor = encode_cursor(position)
    assert decode_cursor(cursor, position.sort, position.order) == position
    assert decode_cursor(None, position.sort, position.order) is None


def _raw(fields: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(fields).encode()).decode().rstrip("=")


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "!!!",
        "e30",
        "eyJjIjogMSwgImkiOiAiJyJ9",
        pytest.param(
            _raw({"c": "2026-10-30T09:00:00+00:00", "i": "SEC-INC-50001"}),
            id="the_old_created_at_format_is_not_accepted_any_more",
        ),
        pytest.param(
            _raw({"s": "createdAt", "o": "desc", "i": "SEC-INC-1", "n": 3}),
            id="a_key_of_the_wrong_type_for_the_sort",
        ),
        pytest.param(
            _raw({"s": "createdAt", "o": "desc", "i": "SEC-INC-1"}),
            id="a_null_key_for_a_key_that_is_never_null",
        ),
        pytest.param(
            _raw({"s": "state", "o": "desc", "i": "SEC-INC-1", "v": "new", "x": 1}),
            id="an_unknown_field",
        ),
        pytest.param(
            _raw({"s": "id", "o": "desc", "i": "SEC-INC-1", "v": "SEC-INC-2"}),
            id="an_id_that_does_not_match_an_id_sort",
        ),
        pytest.param(
            _raw({"s": "priority", "o": "desc", "i": "SEC-INC-1", "n": 9}),
            id="a_priority_rank_out_of_range",
        ),
    ],
)
def test_foreign_cursors_are_rejected(cursor: str) -> None:
    with pytest.raises(ApiError) as caught:
        decode_cursor(cursor, TicketSort.CREATED_AT, SortOrder.DESC)
    assert caught.value.status == 422


def test_cursor_of_another_sort_or_order_is_rejected() -> None:
    cursor = encode_cursor(CURSOR_POSITIONS[0])
    for sort, order in (
        (TicketSort.UPDATED_AT, SortOrder.DESC),
        (TicketSort.CREATED_AT, SortOrder.ASC),
    ):
        with pytest.raises(ApiError) as caught:
            decode_cursor(cursor, sort, order)
        assert caught.value.status == 422


def test_cursor_holds_only_the_sort_key_and_id() -> None:
    position = CURSOR_POSITIONS[3]
    raw = base64.urlsafe_b64decode(encode_cursor(position) + "==")
    assert json.loads(raw) == {"s": "priority", "o": "desc", "i": "SEC-INC-50001", "n": 4}


def test_transition_targets_hide_decision_states() -> None:
    waiting = "waiting_for_approval"
    assert transition_targets(TicketType.FIREWALL_REQUEST, waiting) == []
    assert transition_targets(TicketType.LEAVER, waiting) == ["approved"]
    assert transition_targets(TicketType.FIREWALL_REQUEST, "open") == [waiting, "closed"]
    assert transition_targets(TicketType.INCIDENT, "resolved") == ["in_progress"]


@pytest.mark.parametrize(
    ("fields", "sort"),
    [
        pytest.param({"v": "new", "w": "Malware"}, TicketSort.STATE, id="a_title_off_its_sort"),
        pytest.param({}, TicketSort.TITLE, id="the_title_sort_without_a_title"),
        pytest.param({"v": "malware"}, TicketSort.TITLE, id="the_title_as_v"),
        pytest.param({"w": "x" * 301}, TicketSort.TITLE, id="a_title_too_long"),
        pytest.param({}, TicketSort.ASSIGNMENT_GROUP_ID, id="a_null_team"),
        pytest.param({"n": 2}, TicketSort.ASSIGNEE_ID, id="an_assignee_as_a_number"),
        ({"v": "Not A Slug"}, TicketSort.TYPE),
    ],
)
def test_cursor_keys_must_fit_their_sort(fields: dict[str, object], sort: TicketSort) -> None:
    cursor = _raw({"s": sort.value, "o": "asc", "i": "SEC-INC-50001", **fields})
    with pytest.raises(ApiError) as caught:
        decode_cursor(cursor, sort, SortOrder.ASC)
    assert caught.value.status == 422
