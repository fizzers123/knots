"""SM-010: the decision point ``ueba_user_risk``: the KNOTS default equals the shipped
flow, the catalog, and KNOTS' need-to-know policy on whatever record a flow emits."""

import json
import random
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from knots.testing import Flow, decision_item

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.decisions import DecisionInput, ScoreRecord, Verdict
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.flows import decisions
from vibesoar_worker.ueba.context import (
    MAX_BYTES,
    UebaContext,
    as_json,
    build_context,
    canonical,
    context_sha256,
)
from vibesoar_worker.ueba.decision_spec import FACTOR_NAMES, MESSAGE_KEYS, ueba_default
from vibesoar_worker.ueba.explain import to_scored
from vibesoar_worker.ueba.models import (
    DirectoryUser,
    FactorStatus,
    HrSignal,
    HrSignalKind,
    Observations,
    SignIn,
)
from vibesoar_worker.ueba.peer_groups import build_peer_groups
from vibesoar_worker.ueba.rules import default_record

ROOT = Path(__file__).resolve().parents[4]
FLOW_DIR = ROOT / "flows" / "simple-ueba"
FLOW = Flow.load(FLOW_DIR / "flow.ipynb")
POINT = DecisionPoint.UEBA_USER_RISK
NOW = datetime(2026, 10, 27, 8, 1, tzinfo=UTC)
VERDICT_REVEALING_HR = Verdict.REVIEW
WEB_MESSAGES = ROOT / "apps" / "web" / "src" / "ueba" / "messages.ts"


def _payloads() -> list[dict[str, JsonValue]]:
    return [_payload(p.stem) for p in sorted((FLOW_DIR / "scenarios" / "payloads").glob("*.json"))]


def _payload(name: str) -> dict[str, JsonValue]:
    loaded = json.loads((FLOW_DIR / "scenarios" / "payloads" / f"{name}.json").read_text())
    assert isinstance(loaded, dict)
    return loaded


def _random_context(rng: random.Random) -> dict[str, JsonValue]:
    def day_entry(day: int) -> dict[str, JsonValue]:
        first = rng.randrange(0, 23 * 60)
        last = rng.randrange(first, 24 * 60)
        when = date(2026, 10, day)
        return {
            "day": when.isoformat(),
            "weekday": when.weekday(),
            "first": f"{first // 60:02d}:{first % 60:02d}",
            "last": f"{last // 60:02d}:{last % 60:02d}",
        }

    def days() -> list[JsonValue]:
        return [day_entry(d) for d in sorted(rng.sample(range(1, 28), rng.randrange(0, 8)))]

    cities = ["Zurich", "Geneva", "Lagos", "Konstanz", "Basel"]
    hr_kinds = ["notice_period", "role_change"]
    return {
        "today": "2026-10-27",
        "windowDays": 30,
        "office": rng.choice(["Zurich", None]),
        "sources": {
            "signIns": rng.random() > 0.1,
            "fileActivity": rng.random() > 0.2,
            "hr": rng.random() > 0.3,
            "endpoint": rng.random() > 0.1,
        },
        "signInDays": days(),
        "signInPlaces": [*rng.sample(cities, rng.randrange(0, 4)), *([None] * rng.randrange(0, 2))],
        "peerSignInDays": [days() for _ in range(rng.randrange(0, 5))],
        "peerPlaces": list[JsonValue](sorted(rng.sample(cities, rng.randrange(0, 3)))),
        "fileActivity": [
            {"day": f"2026-10-{d:02d}", "filesRead": rng.randrange(0, 5000)}
            for d in sorted(rng.sample(range(1, 28), rng.randrange(0, 6)))
        ],
        "peerFileReads": list[JsonValue](
            sorted(rng.randrange(1, 2000) for _ in range(rng.randrange(0, 10)))
        ),
        "hrSignals": [
            {
                "kind": rng.choice(hr_kinds),
                "effectiveFrom": (
                    date(2026, 10, 27) - timedelta(days=rng.randrange(-30, 200))
                ).isoformat(),
            }
            for _ in range(rng.randrange(0, 3))
        ],
        "malwareAlerts": [
            {"day": "2026-10-2" + str(rng.randrange(0, 8)), "device": "SYNTH-PC-01"}
            for _ in range(rng.randrange(0, 3))
        ],
    }


CONTEXTS: list[dict[str, JsonValue]] = [
    *_payloads(),
    *(dict(c) for _, c in decisions.spec_for(POINT).synthetic_inputs),
    *(_random_context(random.Random(seed)) for seed in range(60)),  # noqa: S311 - test data
]


@pytest.mark.parametrize("index", range(len(CONTEXTS)))
def test_the_knots_default_decides_exactly_like_the_shipped_flow(index: int) -> None:
    context = CONTEXTS[index]
    flow = FLOW.run([decision_item("user:synthetic-a", context, point=POINT.value)])
    emitted = flow.decision_for("user:synthetic-a")
    assert emitted is not None
    default = default_record("user:synthetic-a", UebaContext.model_validate(context))
    assert ScoreRecord.model_validate(emitted) == default


def test_the_spec_is_registered_with_the_default_and_the_catalog() -> None:
    spec = decisions.spec_for(POINT)
    assert spec.default is ueba_default
    assert (
        spec.factor_names
        == FACTOR_NAMES
        == {
            "off_hours_activity",
            "bulk_downloads",
            "unusual_sign_in_location",
            "hr_signals",
            "malware_on_own_device",
        }
    )
    assert spec.message_keys == MESSAGE_KEYS
    for subject, context in spec.synthetic_inputs:
        assert subject.startswith("user:synthetic-ueba-")
        UebaContext.model_validate(context)
    records = [ueba_default(i) for i in decisions.synthetic_items(POINT)]
    assert len({r.verdict for r in records if r is not None}) >= 2


def test_every_message_key_has_a_text_in_the_web_catalog() -> None:
    text = WEB_MESSAGES.read_text()
    for key in MESSAGE_KEYS:
        assert f'"{key}"' in text, key


def _item(context: dict[str, JsonValue]) -> DecisionInput:
    return DecisionInput(
        id="00000000-0000-4000-8000-000000000001",
        point=POINT,
        subject="user:jmeier",
        context=context,
        requested_at=NOW,
    )


def test_a_broken_context_gives_no_default_so_the_old_score_stays() -> None:
    assert ueba_default(_item({"today": "not a day"})) is None
    assert ueba_default(_item({})) is None


def _departing() -> UebaContext:
    return UebaContext.model_validate(_payload("departing-rm-u10227"))


def test_hr_points_are_only_in_the_envelope_and_the_public_verdict_ignores_them() -> None:
    context = _departing()
    record = default_record("user:u10227", context)
    assert (record.score, record.verdict) == (78, Verdict.REVIEW)
    scored = to_scored("u10227", record, context, computed_at=NOW)
    score_without_the_16_hr_points = 62
    assert scored.public.score == score_without_the_16_hr_points
    hr = next(f for f in scored.public.factors if f.id == "hr_signals")
    assert (hr.status, hr.points, hr.observed, hr.evidence) == (
        FactorStatus.RESTRICTED,
        None,
        None,
        None,
    )
    assert "notice" not in scored.public.model_dump_json().lower()
    assert scored.restricted.score_with_restricted == 78
    assert [(f.id, f.points, f.observed) for f in scored.restricted.factors] == [
        ("hr_signals", 16, "In notice period, no role change")
    ]
    location = next(f for f in scored.public.factors if f.id == "unusual_sign_in_location")
    assert location.observed == "New for the peer group: Konstanz, unknown location"


def test_knots_restricts_hr_even_when_a_flow_forgets_need_to_know() -> None:
    context = UebaContext.model_validate(_payload("advisor-in-notice-period"))
    record = default_record("user:u10302", context)
    careless = record.model_copy(
        update={
            "verdict": VERDICT_REVEALING_HR,
            "factors": [f.model_copy(update={"need_to_know": None}) for f in record.factors],
        }
    )
    scored = to_scored("u10302", careless, context, computed_at=NOW)
    assert scored.public.score == 0
    assert scored.public.verdict is not None
    judged_without_hr = "low_risk"
    assert scored.public.verdict.value == judged_without_hr
    assert scored.public.restricted_factors == ["hr_signals"]
    assert [f.points for f in scored.restricted.factors] == [16]


def test_availability_comes_from_knots_not_from_the_flow() -> None:
    without_file_or_hr_source = _payload("jmeier-sec-inc-48213")
    context = UebaContext.model_validate(without_file_or_hr_source)
    record = default_record("user:jmeier", context)
    scored = to_scored("jmeier", record, context, computed_at=NOW)
    statuses = {f.id: f.status for f in scored.public.factors}
    assert statuses["bulk_downloads"] is FactorStatus.UNAVAILABLE
    assert not scored.public.complete
    assert scored.public.score == 14
    assert scored.public.verdict is not None
    assert scored.public.verdict.value == "likely_victim"
    malware = next(f for f in scored.public.factors if f.id == "malware_on_own_device")
    assert malware.observed == "Yes, today: LAPTOP-ZH-0412 (VaultLeech)"


def _observations(peers: int, sign_ins_each: int) -> tuple[DirectoryUser, Observations]:
    users = [
        DirectoryUser(user_id=f"u{i:04d}", display_name="x", department="D", office="Zurich")
        for i in range(peers + 1)
    ]
    sign_ins = [
        SignIn(
            user_id=u.user_id,
            at=NOW - timedelta(days=d, hours=1),
            city=f"City {i % 50}",
            success=True,
        )
        for i, u in enumerate(users)
        for d in range(sign_ins_each)
    ]
    hr = [
        HrSignal(
            user_id=users[0].user_id,
            kind=HrSignalKind.NOTICE_PERIOD,
            effective_from=date(2026, 10, 1),
        )
    ]
    return users[0], Observations(
        collected_at=NOW,
        users=users,
        sign_ins=sign_ins,
        file_activity=[],
        hr_signals=hr,
        malware_alerts=[],
    )


def test_the_context_stays_below_the_decision_input_limit_and_hashes_stably() -> None:
    user, observations = _observations(peers=60, sign_ins_each=29)
    groups = build_peer_groups(observations.users)
    context = build_context(user, observations, groups, NOW)
    assert len(canonical(context)) <= MAX_BYTES
    assert 0 < len(context.peer_sign_in_days) <= 30
    again = build_context(user, observations, groups, NOW)
    assert context_sha256(again) == context_sha256(context)
    later = build_context(user, observations, groups, NOW + timedelta(days=1))
    window_moved_on = context_sha256(later) != context_sha256(context)
    assert window_moved_on
    data_not_judgement = "noticePeriod" not in json.dumps(as_json(context))
    assert data_not_judgement
