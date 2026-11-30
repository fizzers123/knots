"""Deadline computation from discovery, classification and previous submissions."""

import os
from datetime import UTC, date, datetime, time
from pathlib import Path

from vibesoar_compliance import (
    Anchors,
    Catalog,
    CatalogCache,
    SubmissionTime,
    compute_deadlines,
    load_catalog,
)
from vibesoar_compliance.clock import add_duration, extend_to_business_day, is_business_day
from vibesoar_compliance.documents import Calendar
from vibesoar_contracts.enums import DurationUnit

DISCOVERED = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)


def _due(catalog: Catalog, regime: str, anchors: Anchors) -> dict[str, datetime | None]:
    return {d.rule_id: d.due_at for d in compute_deadlines(catalog.regimes[regime], anchors)}


def test_finma_initial_24h_and_full_72h_after_discovery(catalog: Catalog) -> None:
    assert _due(catalog, "finma", Anchors(discovered_at=DISCOVERED)) == {
        "initial": datetime(2026, 10, 28, 7, 42, tzinfo=UTC),
        "full": datetime(2026, 10, 30, 7, 42, tzinfo=UTC),
    }


def test_isg_completion_waits_for_the_report(catalog: Catalog) -> None:
    due = _due(catalog, "ch-isg", Anchors(discovered_at=DISCOVERED))
    assert due == {"initial": datetime(2026, 10, 28, 7, 42, tzinfo=UTC), "completion": None}


def test_isg_completion_14_calendar_days_across_dst(catalog: Catalog) -> None:
    """Submitted 10:00 Zurich summer time; due 10:00 Zurich winter time, 14 days later."""
    submitted = datetime(2026, 10, 20, 8, 0, tzinfo=UTC)
    anchors = Anchors(discovered_at=DISCOVERED, submissions=[SubmissionTime("initial", submitted)])
    assert _due(catalog, "ch-isg", anchors)["completion"] == datetime(2026, 11, 3, 9, tzinfo=UTC)


def test_dora_initial_before_classification_is_24h_after_awareness(catalog: Catalog) -> None:
    due = _due(catalog, "dora", Anchors(discovered_at=DISCOVERED))
    assert due == {
        "initial": datetime(2026, 10, 28, 7, 42, tzinfo=UTC),
        "intermediate": None,
        "final": None,
    }


def test_dora_initial_4h_after_classification(catalog: Catalog) -> None:
    classified = datetime(2026, 10, 27, 9, 0, tzinfo=UTC)
    anchors = Anchors(discovered_at=DISCOVERED, classified_at=classified)
    assert _due(catalog, "dora", anchors)["initial"] == datetime(2026, 10, 27, 13, tzinfo=UTC)


def test_dora_initial_never_later_than_24h_after_awareness(catalog: Catalog) -> None:
    classified = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
    anchors = Anchors(discovered_at=DISCOVERED, classified_at=classified)
    assert _due(catalog, "dora", anchors)["initial"] == datetime(2026, 10, 28, 7, 42, tzinfo=UTC)


def test_dora_intermediate_over_a_weekend_moves_to_monday_noon(catalog: Catalog) -> None:
    """Initial on Wednesday 10:00 UTC + 72 h = Saturday; extended to Monday 12:00 Berlin."""
    initial = datetime(2026, 10, 28, 10, 0, tzinfo=UTC)
    anchors = Anchors(discovered_at=DISCOVERED, submissions=[SubmissionTime("initial", initial)])
    assert _due(catalog, "dora", anchors)["intermediate"] == datetime(2026, 11, 2, 11, tzinfo=UTC)


def test_dora_intermediate_on_a_weekday_is_not_moved(catalog: Catalog) -> None:
    initial = datetime(2026, 10, 26, 10, 0, tzinfo=UTC)
    anchors = Anchors(discovered_at=DISCOVERED, submissions=[SubmissionTime("initial", initial)])
    assert _due(catalog, "dora", anchors)["intermediate"] == datetime(2026, 10, 29, 10, tzinfo=UTC)


def test_dora_final_one_month_after_the_latest_intermediate(catalog: Catalog) -> None:
    """31 Jan + 1 month = 28 Feb 2027 (a Sunday), so Monday 1 March 12:00 Berlin."""
    anchors = Anchors(
        discovered_at=DISCOVERED,
        submissions=[
            SubmissionTime("initial", datetime(2027, 1, 20, 9, tzinfo=UTC)),
            SubmissionTime("intermediate", datetime(2027, 1, 22, 9, tzinfo=UTC)),
            SubmissionTime("intermediate", datetime(2027, 1, 31, 9, tzinfo=UTC)),
        ],
    )
    deadlines = compute_deadlines(catalog.regimes["dora"], anchors)
    final = next(d for d in deadlines if d.rule_id == "final")
    assert final.due_at == datetime(2027, 3, 1, 11, tzinfo=UTC)
    intermediate = next(d for d in deadlines if d.rule_id == "intermediate")
    assert intermediate.met_at == datetime(2027, 1, 22, 9, tzinfo=UTC), "first submission"


def test_met_at_is_the_first_submission(catalog: Catalog) -> None:
    late = datetime(2026, 10, 29, 8, tzinfo=UTC)
    anchors = Anchors(discovered_at=DISCOVERED, submissions=[SubmissionTime("initial", late)])
    deadlines = {d.rule_id: d for d in compute_deadlines(catalog.regimes["finma"], anchors)}
    assert deadlines["initial"].met_at == late
    assert deadlines["full"].met_at is None


def test_no_anchor_no_deadline(catalog: Catalog) -> None:
    due = _due(catalog, "finma", Anchors(discovered_at=None))
    assert due == {"initial": None, "full": None}


def test_holiday_extension() -> None:
    cal = Calendar(timezone="Europe/Berlin", holidays=[date(2026, 12, 25)])
    friday_holiday = datetime(2026, 12, 25, 9, tzinfo=UTC)
    assert not is_business_day(friday_holiday, cal)
    assert extend_to_business_day(friday_holiday, cal) == datetime(2026, 12, 28, 9, tzinfo=UTC)


def test_extension_keeps_the_time_of_day_without_extend_until() -> None:
    cal = Calendar(timezone="UTC")
    saturday = datetime(2026, 10, 31, 17, 30, tzinfo=UTC)
    assert extend_to_business_day(saturday, cal) == datetime(2026, 11, 2, 17, 30, tzinfo=UTC)


def test_extension_to_noon() -> None:
    cal = Calendar(timezone="UTC", extend_until=time(12))
    sunday = datetime(2026, 11, 1, 23, 0, tzinfo=UTC)
    assert extend_to_business_day(sunday, cal) == datetime(2026, 11, 2, 12, tzinfo=UTC)
    monday = datetime(2026, 11, 2, 23, 0, tzinfo=UTC)
    assert extend_to_business_day(monday, cal) == monday, "business days stay unchanged"


def test_custom_weekend() -> None:
    cal = Calendar(timezone="UTC", weekend_days=[5, 6])
    friday = datetime(2026, 10, 30, 8, tzinfo=UTC)
    assert extend_to_business_day(friday, cal) == datetime(2026, 11, 1, 8, tzinfo=UTC)


def test_add_duration_units() -> None:
    cal = Calendar(timezone="Europe/Zurich")
    one_pm_cet_the_day_before_dst_starts = datetime(2026, 3, 28, 12, tzinfo=UTC)
    start = one_pm_cet_the_day_before_dst_starts
    assert add_duration(start, 24, DurationUnit.HOURS, cal) == datetime(2026, 3, 29, 12, tzinfo=UTC)
    assert add_duration(start, 1, DurationUnit.DAYS, cal) == datetime(2026, 3, 29, 11, tzinfo=UTC)
    leap = datetime(2028, 1, 31, 12, tzinfo=UTC)
    assert add_duration(leap, 1, DurationUnit.MONTHS, cal) == datetime(2028, 2, 29, 12, tzinfo=UTC)
    december = datetime(2026, 12, 15, 12, tzinfo=UTC)
    assert add_duration(december, 2, DurationUnit.MONTHS, cal) == datetime(
        2027, 2, 15, 12, tzinfo=UTC
    )


def test_changing_a_deadline_in_the_data_changes_the_clock(data_dir: Path) -> None:
    """Acceptance: a data edit changes the clock, no code change and no restart."""
    cache = CatalogCache(data_dir)
    anchors = Anchors(discovered_at=DISCOVERED)
    before = compute_deadlines(cache.get().regimes["finma"], anchors)
    assert before[0].due_at == datetime(2026, 10, 28, 7, 42, tzinfo=UTC)

    path = data_dir / "regimes" / "finma.yaml"
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace(
            "{ anchor: discovered, amount: 24, unit: hours }",
            "{ anchor: discovered, amount: 12, unit: hours }",
        ),
        encoding="utf-8",
    )
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))

    after = compute_deadlines(cache.get().regimes["finma"], anchors)
    assert after[0].due_at == datetime(2026, 10, 27, 19, 42, tzinfo=UTC)
    assert compute_deadlines(load_catalog(data_dir).regimes["finma"], anchors) == after
