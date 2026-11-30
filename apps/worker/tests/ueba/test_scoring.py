"""The factor rules, one by one, including the negative cases."""

from datetime import UTC, date, datetime, timedelta

import pytest

from vibesoar_worker.ueba.context import build_context
from vibesoar_worker.ueba.models import (
    Band,
    DailyFileActivity,
    DirectoryUser,
    FactorStatus,
    HrSignal,
    HrSignalKind,
    MalwareAlert,
    Observations,
    SignIn,
    Verdict,
    band_for,
)
from vibesoar_worker.ueba.peer_groups import build_peer_groups
from vibesoar_worker.ueba.scoring import (
    bulk_download_factor,
    hr_factor,
    is_off_hours,
    location_factor,
    malware_factor,
    off_hours_factor,
    score_all,
)

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=UTC)
"""A Friday."""
WEEKDAY_NIGHT = datetime(2026, 10, 28, 19, 30, tzinfo=UTC)
"""Wednesday 20:30 in Zurich."""
WEEKDAY_NOON = datetime(2026, 10, 28, 11, 0, tzinfo=UTC)


def _user(login: str, department: str = "Finance", office: str = "Zurich") -> DirectoryUser:
    return DirectoryUser(user_id=login, display_name=login, department=department, office=office)


def _sign_in(login: str, at: datetime, city: str = "Zurich", success: bool = True) -> SignIn:
    return SignIn(user_id=login, at=at, city=city, success=success)


def _obs(**kwargs: object) -> Observations:
    base: dict[str, object] = {
        "collected_at": NOW,
        "users": [_user("ann"), _user("ben"), _user("cleo")],
        "sign_ins": [],
        "file_activity": [],
        "hr_signals": [],
        "malware_alerts": [],
    }
    base.update(kwargs)
    return Observations.model_validate(base)


@pytest.mark.parametrize(
    ("at", "off"),
    [
        (datetime(2026, 10, 28, 6, 0, tzinfo=UTC), False),
        (datetime(2026, 10, 28, 5, 59, tzinfo=UTC), True),
        (datetime(2026, 10, 23, 5, 0, tzinfo=UTC), False),
        (datetime(2026, 10, 28, 17, 59, tzinfo=UTC), False),
        (datetime(2026, 10, 28, 18, 0, tzinfo=UTC), True),
        (datetime(2026, 10, 31, 10, 0, tzinfo=UTC), True),
    ],
    ids=[
        "07:00-in-zurich-cet-utc+1",
        "06:59-in-zurich",
        "07:00-in-zurich-cest-utc+2",
        "18:59",
        "19:00",
        "saturday",
    ],
)
def test_business_hours_are_weekdays_7_to_19_in_zurich(at: datetime, off: bool) -> None:
    assert is_off_hours(at) is off


def test_off_hours_points_per_day_above_the_peer_median_capped() -> None:
    nights = [_sign_in("ann", WEEKDAY_NIGHT - timedelta(days=d)) for d in range(5)]
    factor = off_hours_factor("ann", ["ben", "cleo"], nights, NOW)
    assert (factor.points, factor.evidence) == (18, {"offHoursDays": 5, "peerMedian": 0})

    two = off_hours_factor("ann", ["ben"], nights[:2], NOW)
    assert two.points == 12


def test_off_hours_like_the_peers_scores_nothing() -> None:
    sign_ins = [_sign_in(u, WEEKDAY_NIGHT) for u in ("ann", "ben", "cleo")]
    assert off_hours_factor("ann", ["ben", "cleo"], sign_ins, NOW).points == 0


def test_off_hours_ignores_failed_old_and_business_hour_sign_ins() -> None:
    sign_ins = [
        _sign_in("ann", WEEKDAY_NIGHT, success=False),
        _sign_in("ann", WEEKDAY_NIGHT - timedelta(days=31)),
        _sign_in("ann", WEEKDAY_NOON),
    ]
    factor = off_hours_factor("ann", [], sign_ins, NOW)
    assert (factor.points, factor.observed) == (0, "None in 30 days")


def test_bulk_days_need_500_files_and_three_times_the_peer_median() -> None:
    day = date(2026, 10, 28)
    below_three_times_the_peers = DailyFileActivity(user_id="ann", day=day, files_read=899)
    outside_the_window = DailyFileActivity(
        user_id="ann", day=day - timedelta(days=40), files_read=9000
    )
    activity = [
        DailyFileActivity(user_id="ben", day=day, files_read=300),
        DailyFileActivity(user_id="cleo", day=day, files_read=300),
        below_three_times_the_peers,
        DailyFileActivity(user_id="ann", day=day - timedelta(days=1), files_read=900),
        DailyFileActivity(user_id="ann", day=day - timedelta(days=2), files_read=5000),
        outside_the_window,
    ]
    factor = bulk_download_factor("ann", ["ben", "cleo"], activity, NOW)
    assert factor.evidence == {"bulkDays": 2, "threshold": 900}
    assert factor.points == 16


def test_bulk_minimum_applies_without_peers() -> None:
    activity = [DailyFileActivity(user_id="ann", day=date(2026, 10, 28), files_read=499)]
    assert bulk_download_factor("ann", [], activity, NOW).points == 0


def test_location_is_usual_for_the_office_or_a_peer() -> None:
    sign_ins = [
        _sign_in("ann", WEEKDAY_NOON, "Zurich"),
        _sign_in("ann", WEEKDAY_NOON, "Geneva"),
        _sign_in("ben", WEEKDAY_NOON, "Geneva"),
        _sign_in("ann", WEEKDAY_NOON, "Lagos"),
        _sign_in("ann", WEEKDAY_NOON, "Minsk"),
        _sign_in("ann", WEEKDAY_NOON, "Hanoi"),
        _sign_in("ann", WEEKDAY_NOON, "Oslo", success=False),
    ]
    factor = location_factor(_user("ann"), ["ben"], sign_ins, NOW)
    assert factor.evidence == {"places": 5, "unusualPlaces": 3}
    capped = 20
    assert factor.points == capped
    usual = location_factor(_user("ann"), ["ben"], sign_ins[:3], NOW)
    assert (usual.points, usual.observed) == (0, "Geneva, Zurich only")


def test_hr_notice_period_and_recent_role_change() -> None:
    signals = [
        HrSignal(user_id="ann", kind=HrSignalKind.NOTICE_PERIOD, effective_from=date(2026, 10, 1)),
        HrSignal(user_id="ann", kind=HrSignalKind.ROLE_CHANGE, effective_from=date(2026, 9, 1)),
    ]
    factor = hr_factor("ann", signals, NOW)
    assert (factor.points, factor.observed) == (
        24,
        "In notice period, role change in the last 90 days",
    )


def test_hr_signals_that_ended_lie_ahead_or_belong_to_others_score_nothing() -> None:
    signals = [
        HrSignal(
            user_id="ann",
            kind=HrSignalKind.NOTICE_PERIOD,
            effective_from=date(2026, 1, 1),
            effective_to=date(2026, 3, 31),
        ),
        HrSignal(user_id="ann", kind=HrSignalKind.ROLE_CHANGE, effective_from=date(2026, 6, 1)),
        HrSignal(user_id="ann", kind=HrSignalKind.NOTICE_PERIOD, effective_from=date(2026, 12, 1)),
        HrSignal(user_id="ben", kind=HrSignalKind.NOTICE_PERIOD, effective_from=date(2026, 10, 1)),
    ]
    factor = hr_factor("ann", signals, NOW)
    assert (factor.points, factor.observed) == (0, "No notice period, no role change")


def test_malware_counts_once_within_the_window() -> None:
    alerts = [
        MalwareAlert(user_id="ann", alert_id="a1", device_name="PC-1", threat="X", at=NOW),
        MalwareAlert(user_id="ann", alert_id="a2", device_name="PC-1", at=NOW - timedelta(days=2)),
    ]
    assert malware_factor("ann", alerts, NOW).points == 14
    old = [alerts[1].model_copy(update={"at": NOW - timedelta(days=31)})]
    assert malware_factor("ann", old, NOW).points == 0
    assert malware_factor("ben", alerts, NOW).points == 0


def test_a_missing_source_is_unavailable_not_zero_risk() -> None:
    scored = score_all(_obs(sign_ins=None, file_activity=None, malware_alerts=None), NOW)[0]
    statuses = {f.id: f.status for f in scored.public.factors}
    assert statuses == {
        "off_hours_activity": FactorStatus.UNAVAILABLE,
        "bulk_downloads": FactorStatus.UNAVAILABLE,
        "unusual_sign_in_location": FactorStatus.UNAVAILABLE,
        "hr_signals": FactorStatus.RESTRICTED,
        "malware_on_own_device": FactorStatus.UNAVAILABLE,
    }
    assert not scored.public.complete


def test_a_user_without_a_sign_in_account_is_unavailable_and_no_peer() -> None:
    """GP-007: an AD account Entra ID does not hold (not synced, a privileged admin
    account) has no cloud sign-ins to judge, and does not lower its peers' median.

    ann's only sign-in peer is ben (3 nights each): nothing above the median. Were cleo
    counted with 0 nights, the median would be 2 and ann would score a day."""
    nights = [
        _sign_in(login, WEEKDAY_NIGHT - timedelta(days=d))
        for login in ("ann", "ben")
        for d in range(3)
    ]
    observations = _obs(sign_ins=nights, sign_in_accounts=["ann", "ben"])
    scored = {s.user_id: s for s in score_all(observations, NOW)}

    cleo = {f.id: f.status for f in scored["cleo"].public.factors}
    assert cleo["off_hours_activity"] is FactorStatus.UNAVAILABLE
    assert cleo["unusual_sign_in_location"] is FactorStatus.UNAVAILABLE
    assert cleo["bulk_downloads"] is FactorStatus.OBSERVED
    assert not scored["cleo"].public.complete
    ann = {f.id: f for f in scored["ann"].public.factors}
    assert ann["off_hours_activity"].status is FactorStatus.OBSERVED
    assert ann["off_hours_activity"].points == 0
    assert scored["ann"].public.complete is scored["ben"].public.complete

    groups = build_peer_groups(observations.users)
    context = build_context(_user("ann"), observations, groups, NOW)
    assert context.sources.sign_ins
    assert len(context.peer_sign_in_days) == 1
    assert not build_context(_user("cleo"), observations, groups, NOW).sources.sign_ins


def test_without_an_account_list_every_user_has_sign_ins() -> None:
    observations = _obs(sign_ins=[_sign_in("ann", WEEKDAY_NOON)])
    assert observations.sign_in_accounts is None
    for scored in score_all(observations, NOW):
        statuses = {f.id: f.status for f in scored.public.factors}
        assert statuses["off_hours_activity"] is FactorStatus.OBSERVED, scored.user_id


def test_public_score_excludes_hr_and_the_envelope_includes_it() -> None:
    signals = [
        HrSignal(user_id="ann", kind=HrSignalKind.NOTICE_PERIOD, effective_from=date(2026, 10, 1))
    ]
    nights = [_sign_in("ann", WEEKDAY_NIGHT - timedelta(days=d)) for d in range(3)]
    ann = score_all(_obs(hr_signals=signals, sign_ins=nights), NOW)[0]
    assert ann.user_id == "ann"
    assert ann.public.score == 18
    assert ann.restricted.score_with_restricted == 34
    assert ann.restricted.band_with_restricted is Band.MEDIUM
    assert ann.restricted.verdict_with_restricted is Verdict.REVIEW
    assert ann.public.verdict is Verdict.LOW_RISK


@pytest.mark.parametrize(
    ("score", "band"), [(0, Band.LOW), (29, Band.LOW), (30, Band.MEDIUM), (60, Band.HIGH)]
)
def test_bands(score: int, band: Band) -> None:
    assert band_for(score) is band


def test_peer_groups_come_from_department_and_office() -> None:
    groups = build_peer_groups(
        [
            _user("ann"),
            _user("ben"),
            _user("cleo", "Finance", "Geneva"),
            DirectoryUser(user_id="dan", display_name="dan"),
        ]
    )
    assert groups["ann"] == groups["ben"]
    assert (groups["ann"].id, groups["ann"].label, groups["ann"].size) == (
        "finance-zurich",
        "Finance, Zurich",
        2,
    )
    assert groups["cleo"].id == "finance-geneva"
    assert groups["dan"].label == "No department, No office"
