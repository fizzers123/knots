"""The reasons for a delay, for every statutory deadline of every regime (AN-051).

A submission recorded after the due time of a ``statutory`` rule (``submittedAt`` later than
``dueAt``; at the due instant itself it is on time) states its reasons
(``422 delay_reason_required``). Until AN-051 only the privacy regimes asked (AN-011);
FINMA, ISG and DORA now do too. GDPR Art. 33's notification is covered in
``test_privacy_submissions.py``. The reasons are free text: the event carries their hash
only, and a reason of whitespace only counts as none (the contract strips it: 422
``string_too_short``; the service treats one that reaches it as missing).

The incident is SEC-INC-48213, aware at 2026-10-27 07:42 UTC (``conftest.DISCOVERED``).
"""

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.compliance import ReportingObligation

from .conftest import DISCOVERED, INCIDENT, Caller, outbox_count, outbox_since

LATER = datetime(2027, 1, 31, 9, 0, tzinfo=UTC)
"""The time of the requests: after every due time below, so a late time is not future."""
DECISIONS: dict[str, dict[str, object]] = {
    "finma": {"applies": True, "criteriaMet": ["successful-attack"], "rationale": "C2 reached."},
    "ch-isg": {
        "applies": True,
        "criteriaMet": ["manipulation-or-leak"],
        "rationale": "Credentials were stolen.",
    },
    "dora": {
        "applies": True,
        "criteriaMet": ["critical-services", "data-losses"],
        "rationale": "E-banking credentials affected.",
    },
}
REASON = "The criticality assessment took longer than planned."


def iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


ON_TIME_INITIAL = DISCOVERED + timedelta(hours=22)
"""2026-10-28 05:42 UTC: before every initial report's due time."""
CH_ISG_COMPLETION_DUE = ON_TIME_INITIAL + timedelta(days=14)
"""14 calendar days in Europe/Zurich; no clock change between, so 14 x 24 hours."""
DORA_INTERMEDIATE_DUE = datetime(2026, 11, 2, 11, 0, tzinfo=UTC)
"""72 h after the initial is Saturday 2026-10-31 05:42 UTC: the next business day, Monday
2026-11-02, at 12:00 Europe/Berlin (CET, UTC+1)."""
DORA_FINAL_DUE = datetime(2026, 11, 30, 8, 0, tzinfo=UTC)
"""One calendar month after the intermediate in Europe/Berlin: Monday 2026-11-30 09:00 CET,
08:00 UTC, a business day."""

CASES: list[tuple[str, str, list[tuple[str, datetime]], datetime, datetime]] = [
    ("finma", "initial", [], DISCOVERED + timedelta(hours=24), DISCOVERED + timedelta(hours=25)),
    ("finma", "full", [], DISCOVERED + timedelta(hours=72), DISCOVERED + timedelta(hours=80)),
    ("ch-isg", "initial", [], DISCOVERED + timedelta(hours=24), DISCOVERED + timedelta(days=2)),
    (
        "ch-isg",
        "completion",
        [("initial", ON_TIME_INITIAL)],
        CH_ISG_COMPLETION_DUE,
        ON_TIME_INITIAL + timedelta(days=15),
    ),
    ("dora", "initial", [], DISCOVERED + timedelta(hours=24), DISCOVERED + timedelta(hours=30)),
    (
        "dora",
        "intermediate",
        [("initial", ON_TIME_INITIAL)],
        DORA_INTERMEDIATE_DUE,
        datetime(2026, 11, 2, 11, 1, tzinfo=UTC),
    ),
    (
        "dora",
        "final",
        [("initial", ON_TIME_INITIAL), ("intermediate", datetime(2026, 10, 30, 8, 0, tzinfo=UTC))],
        DORA_FINAL_DUE,
        datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
    ),
]
"""Regime, rule, earlier submissions on time, due time and a late time. DORA's initial is
due at the earlier of 4 h after the classification (decided at ``LATER``) and 24 h after
awareness."""
IDS = [f"{regime}:{rule}" for regime, rule, *_ in CASES]


@pytest.fixture(autouse=True)
def later(caller: Caller) -> None:
    caller.now = LATER


async def obligation(client: httpx.AsyncClient, regime: str) -> ReportingObligation:
    response = await client.get(f"/tickets/{INCIDENT}/reporting")
    assert response.status_code == 200, response.text
    found = [ReportingObligation.model_validate(o) for o in response.json()]
    return next(o for o in found if o.regime_id == regime)


async def submit(
    client: httpx.AsyncClient, regime: str, rule: str, at: datetime, **extra: str
) -> httpx.Response:
    body: Mapping[str, object] = {
        "ruleId": rule,
        "submittedAt": iso(at),
        "authorityReference": f"{regime.upper()}-{rule}-{at:%Y%m%d%H%M}",
        **extra,
    }
    return await client.post(f"/tickets/{INCIDENT}/reporting/{regime}/submissions", json=body)


async def prepare(
    client: httpx.AsyncClient, regime: str, earlier: list[tuple[str, datetime]]
) -> None:
    response = await client.put(
        f"/tickets/{INCIDENT}/reporting/{regime}/assessment", json=DECISIONS[regime]
    )
    assert response.status_code == 200, response.text
    for rule, at in earlier:
        recorded = await submit(client, regime, rule, at)
        assert recorded.status_code == 201, recorded.text


def required(response: httpx.Response) -> None:
    assert response.status_code == 422, response.text
    assert response.json()["details"] == {"field": "delayReason", "reason": "delay_reason_required"}


@pytest.mark.parametrize(("regime", "rule", "earlier", "due", "late"), CASES, ids=IDS)
async def test_the_due_time_is_the_one_the_reasons_are_measured_against(
    client: httpx.AsyncClient,
    regime: str,
    rule: str,
    earlier: list[tuple[str, datetime]],
    due: datetime,
    late: datetime,
) -> None:
    del late
    await prepare(client, regime, earlier)
    deadline = next(d for d in (await obligation(client, regime)).deadlines if d.rule_id == rule)
    assert deadline.due_at == due


@pytest.mark.parametrize(("regime", "rule", "earlier", "due", "late"), CASES, ids=IDS)
async def test_a_late_statutory_submission_without_reasons_is_refused(
    client: httpx.AsyncClient,
    session: AsyncSession,
    regime: str,
    rule: str,
    earlier: list[tuple[str, datetime]],
    due: datetime,
    late: datetime,
) -> None:
    """Whitespace only is no reason either: the contract strips it, so it is refused as too
    short."""
    del due
    await prepare(client, regime, earlier)
    before = await outbox_count(session)
    required(await submit(client, regime, rule, late))
    whitespace_only = " \t "
    blank = await submit(client, regime, rule, late, delayReason=whitespace_only)
    assert blank.status_code == 422, blank.text
    assert blank.json()["details"] == {
        "errors": [{"loc": ["body", "delayReason"], "type": "string_too_short"}]
    }
    assert await outbox_count(session) == before


@pytest.mark.parametrize(("regime", "rule", "earlier", "due", "late"), CASES, ids=IDS)
async def test_a_late_statutory_submission_with_reasons_is_recorded_and_only_hashed(
    client: httpx.AsyncClient,
    session: AsyncSession,
    regime: str,
    rule: str,
    earlier: list[tuple[str, datetime]],
    due: datetime,
    late: datetime,
) -> None:
    del due
    await prepare(client, regime, earlier)
    before = await outbox_count(session)
    response = await submit(client, regime, rule, late, delayReason=f"  {REASON}\n")
    assert response.status_code == 201, response.text
    submission = next(
        s
        for s in ReportingObligation.model_validate(response.json()).submissions
        if s.rule_id == rule
    )
    assert submission.delay_reason == REASON
    (event,) = await outbox_since(session, before)
    assert event.payload["late"] is True
    assert len(str(event.payload["delayReasonSha256"])) == 64
    assert REASON not in str(event.payload)


@pytest.mark.parametrize(("regime", "rule", "earlier", "due", "late"), CASES, ids=IDS)
async def test_at_the_due_instant_a_submission_is_on_time(
    client: httpx.AsyncClient,
    session: AsyncSession,
    regime: str,
    rule: str,
    earlier: list[tuple[str, datetime]],
    due: datetime,
    late: datetime,
) -> None:
    del late
    await prepare(client, regime, earlier)
    before = await outbox_count(session)
    response = await submit(client, regime, rule, due)
    assert response.status_code == 201, response.text
    (event,) = await outbox_since(session, before)
    assert event.payload["late"] is False
    assert "delayReasonSha256" not in event.payload
