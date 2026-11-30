"""KNOTS Simple UEBA: synthetic users and synthetic activity only."""

from pathlib import Path

from knots import JsonObject
from knots.testing import Flow, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-ueba-user-risk.ipynb")
POINT = "ueba_user_risk"
TODAY = "2026-10-27"  # a Tuesday
ALL_SOURCES = {"signIns": True, "fileActivity": True, "hr": True, "endpoint": True}


def context(**values: object) -> dict[str, object]:
    base: dict[str, object] = {
        "today": TODAY,
        "windowDays": 30,
        "office": "Zurich",
        "sources": ALL_SOURCES,
        "peerSignInDays": [[], []],
    }
    base.update(values)
    return base


def night(day: int, weekday: int) -> dict[str, object]:
    return {"day": f"2026-10-{day:02d}", "weekday": weekday, "first": "08:10", "last": "22:40"}


def office_day(day: int, weekday: int) -> dict[str, object]:
    return {"day": f"2026-10-{day:02d}", "weekday": weekday, "first": "07:00", "last": "18:59"}


def score(ctx: dict[str, object], **parameters: object) -> JsonObject:
    result = FLOW.run([decision_item("user:synthetic-a", ctx, point=POINT)], parameters=parameters)
    found = result.decision_for("user:synthetic-a")
    assert found is not None
    return found


def factors(record: JsonObject) -> dict[str, JsonObject]:
    listed = record["factors"]
    assert isinstance(listed, list)
    return {str(f["name"]): f for f in listed if isinstance(f, dict)}


def fields(record: JsonObject, name: str) -> JsonObject:
    found = factors(record)[name]["fields"]
    assert isinstance(found, dict)
    return found


def test_the_weights_add_up_to_100() -> None:
    weights = FLOW.notebook.parameter_defaults()["weights"]
    assert isinstance(weights, dict)
    assert sum(v for v in weights.values() if isinstance(v, int)) == 100


def test_only_the_own_device_hit_is_a_likely_victim_with_14() -> None:
    record = score(
        context(
            signInPlaces=[],
            malwareAlerts=[
                {"day": "2026-10-20", "device": "SYNTH-PC-01"},
                {"day": TODAY, "device": "SYNTH-PC-01", "threat": "SynthStealer"},
            ],
        )
    )
    assert (record["score"], record["verdict"]) == (14, "likely_victim")
    assert list(factors(record)) == [
        "off_hours_activity",
        "bulk_downloads",
        "unusual_sign_in_location",
        "hr_signals",
        "malware_on_own_device",
    ]
    assert fields(record, "malware_on_own_device") == {
        "available": True,
        "alerts": 2,
        "lastDay": TODAY,
        "today": True,
        "device": "SYNTH-PC-01",
        "threat": "SynthStealer",
    }
    assert factors(record)["hr_signals"]["needToKnow"] == "hr"
    assert fields(record, "hr_signals")["verdictWithRestricted"] == "likely_victim"


def test_off_hours_count_above_the_peers_median_and_are_capped() -> None:
    own = [night(d, w) for d, w in ((19, 0), (20, 1), (21, 2), (22, 3), (24, 5))]
    weekend = {"day": "2026-10-25", "weekday": 6, "first": "10:00", "last": "11:00"}
    peers = [[night(19, 0)], [night(20, 1), office_day(21, 2)], [office_day(22, 3)]]
    record = score(context(signInDays=[*own, weekend], peerSignInDays=peers))
    off = factors(record)["off_hours_activity"]
    assert (off["points"], off["weight"]) == (18.0, 18.0)  # 6 days, peer median 1: capped
    assert fields(record, "off_hours_activity")["peerMedian"] == 1
    like_peers = score(context(signInDays=[night(19, 0)], peerSignInDays=[[night(20, 1)]]))
    assert factors(like_peers)["off_hours_activity"]["points"] == 0.0


def test_business_hours_are_parameters() -> None:
    early = {"day": "2026-10-20", "weekday": 1, "first": "06:30", "last": "12:00"}
    assert factors(score(context(signInDays=[early])))["off_hours_activity"]["points"] == 6.0
    later_desk = {"start": "06:00", "end": "19:00", "weekdays": [0, 1, 2, 3, 4]}
    moved = score(context(signInDays=[early]), business_hours=later_desk)
    assert factors(moved)["off_hours_activity"]["points"] == 0.0


def test_bulk_days_need_the_minimum_and_three_times_the_peer_median() -> None:
    activity = [
        {"day": "2026-10-20", "filesRead": 899},
        {"day": "2026-10-21", "filesRead": 900},
        {"day": "2026-10-22", "filesRead": 5000},
        {"day": "2026-10-22", "filesRead": 6000},
        {"day": "not a day", "filesRead": 9000},
    ]
    record = score(context(fileActivity=activity, peerFileReads=[300, 300, 0, "x"]))
    assert fields(record, "bulk_downloads") == {
        "available": True,
        "bulkDays": 2,
        "threshold": 900,
        "lastBulkDay": "2026-10-22",
    }
    assert factors(record)["bulk_downloads"]["points"] == 16.0


def test_places_are_usual_for_the_office_or_a_peer_and_unknown_is_unusual() -> None:
    record = score(
        context(
            signInPlaces=["Zurich", "Geneva", "Lagos", None],
            peerPlaces=["geneva"],
        )
    )
    assert fields(record, "unusual_sign_in_location") == {
        "available": True,
        "places": 4,
        "unusualPlaces": 2,
        "placeNames": "Geneva, Lagos, Zurich, unknown location",
        "unusualNames": "Lagos, unknown location",
    }
    assert factors(record)["unusual_sign_in_location"]["points"] == 20.0
    assert record["verdict"] == "low_risk"


def test_hr_signals_are_need_to_know_and_kept_out_of_the_verdict() -> None:
    record = score(
        context(
            hrSignals=[
                {"kind": "notice_period", "effectiveFrom": "2026-10-23"},
                {"kind": "role_change", "effectiveFrom": "2026-09-01"},
                {"kind": "notice_period", "effectiveFrom": "2026-12-01"},  # ahead
                {"kind": "role_change", "effectiveFrom": "bad"},
            ],
            signInDays=[night(19, 0)],
        )
    )
    hr = factors(record)["hr_signals"]
    assert (hr["points"], hr["needToKnow"], hr["messageKey"]) == (
        24.0,
        "hr",
        "ueba.factor.hr_signals",
    )
    assert record["score"] == 30
    assert record["verdict"] == "low_risk"  # judged without HR: 6 points
    assert fields(record, "hr_signals")["verdictWithRestricted"] == "review"
    ended = score(
        context(
            hrSignals=[
                {
                    "kind": "notice_period",
                    "effectiveFrom": "2026-01-01",
                    "effectiveTo": "2026-03-31",
                },
                {"kind": "role_change", "effectiveFrom": "2026-06-01"},
            ]
        )
    )
    assert factors(ended)["hr_signals"]["points"] == 0.0


def test_the_review_threshold_is_a_parameter() -> None:
    ctx = context(signInDays=[night(19, 0), night(20, 1), night(21, 2)])
    assert score(ctx)["verdict"] == "low_risk"
    assert score(ctx, review_from=18)["verdict"] == "review"


def test_a_source_that_is_not_connected_is_unavailable_not_zero_risk() -> None:
    record = score(context(sources={"signIns": True}))
    assert fields(record, "bulk_downloads") == {"available": False}
    assert factors(record)["bulk_downloads"]["messageKey"] == "ueba.factor.unavailable"
    assert fields(record, "hr_signals") == {"available": False, "verdictWithRestricted": "low_risk"}
    nothing = score(context(sources="not an object"))
    assert {f["messageKey"] for f in factors(nothing).values()} == {"ueba.factor.unavailable"}


def test_broken_context_values_count_as_nothing() -> None:
    record = score(
        context(
            signInDays=[{"day": "2026-10-20", "weekday": 1, "first": "7:00", "last": 3}, "x"],
            peerSignInDays="not a list",
            peerFileReads="not a list",
            peerPlaces="not a list",
            signInPlaces="not a list",
            today=7,
            malwareAlerts=[{"day": TODAY, "device": ""}],
        )
    )
    assert record["score"] == 0
    raw = FLOW.run([{**decision_item("user:synthetic-b", point=POINT), "context": "no"}])
    assert [s["score"] for s in raw.scores] == [0]
