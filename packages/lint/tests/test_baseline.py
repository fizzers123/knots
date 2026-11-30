import pytest

from vibesoar_lint.baseline import (
    BaselineError,
    excesses,
    parse_baseline,
    raised,
    render_baseline,
    shrunk,
)


def test_the_file_round_trips_sorted_without_zero_entries() -> None:
    text = render_baseline({"b.py": 2, "a.py": 1, "c.py": 0})
    assert parse_baseline(text) == {"a.py": 1, "b.py": 2}
    assert text.index('"a.py"') < text.index('"b.py"')


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '{"rule": "VL-2", "files": {}}',
        '{"rule": "VL-1", "files": []}',
        '{"rule": "VL-1", "files": {"a.py": 0}}',
        '{"rule": "VL-1", "files": {"a.py": "3"}}',
    ],
)
def test_a_malformed_baseline_is_refused(text: str) -> None:
    with pytest.raises(BaselineError):
        parse_baseline(text)


def test_a_file_may_never_go_above_its_count() -> None:
    found = excesses({"a.py": 2}, {"a.py": 3, "b.py": 2})
    assert [(e.path, e.count, e.allowed) for e in found] == [("a.py", 3, 2), ("b.py", 2, 0)]


def test_a_new_file_starts_at_zero() -> None:
    found = excesses({}, {"new.py": 1})
    assert [(e.path, e.allowed) for e in found] == [("new.py", 0)]


def test_at_most_the_baseline_passes() -> None:
    assert excesses({"a.py": 5}, {"a.py": 3}) == []


def test_shrink_lowers_drops_and_never_raises() -> None:
    baseline = {"lower.py": 5, "same.py": 2, "clean.py": 4, "gone.py": 3}
    today = {"lower.py": 3, "same.py": 9, "new.py": 7}
    assert shrunk(baseline, today) == {"lower.py": 3, "same.py": 2}


def test_a_raise_is_a_higher_count_or_a_new_entry() -> None:
    assert raised({"a.py": 2, "b.py": 1}, {"a.py": 3, "b.py": 1, "c.py": 1}) == ["a.py", "c.py"]
    assert raised({"a.py": 2}, {"a.py": 1}) == []
