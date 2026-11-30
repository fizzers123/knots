"""The rate budgets of one process (NB-094): windows, pacing, the wait, a 429's block,
pages, and the poll's share."""

import pytest

from vibesoar_contracts.notebooks import SourceRateLimit
from vibesoar_worker.connectors.budgets import (
    RateBudgets,
    RateBudgetSettings,
    RateBudgetSkippedError,
)

MDE = "defender-endpoint"
ALERTS = SourceRateLimit.model_validate(
    {
        "windows": [{"calls": 100, "seconds": 60}, {"calls": 1500, "seconds": 3600}],
        "requests": ["alerts"],
        "queryKinds": ["alerts"],
    }
)
SIGN_INS = SourceRateLimit.model_validate(
    {
        "windows": [{"calls": 5, "seconds": 10}],
        "requests": ["audit_logs_sign_ins"],
        "queryKinds": ["sign_ins"],
    }
)


class Clock:
    def __init__(self) -> None:
        self.at = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.at

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.at += seconds


def budgets(clock: Clock, **settings: float) -> RateBudgets:
    found = RateBudgets(RateBudgetSettings.model_validate(settings), clock=clock, sleep=clock.sleep)
    found.configure(MDE, {"list-alerts": ALERTS}, events_request="alerts")
    found.configure("entra-id", {"sign-in-logs": SIGN_INS})
    return found


def test_requests_and_query_kinds_find_their_budget() -> None:
    """The mock world's one query request of the alerts kind shares the alerts budget."""
    found = budgets(Clock())
    alerts = found.budget(MDE, "alerts")
    assert alerts is not None
    assert found.budget(MDE, "query", "alerts") is alerts
    assert found.events_budget(MDE) is alerts
    assert found.budget(MDE, "machines") is None
    assert found.budget(MDE, "query", "device") is None
    assert found.budget("tenable", "assets") is None


async def test_a_request_without_a_budget_is_never_held() -> None:
    clock = Clock()
    found = budgets(clock)
    for _ in range(1000):
        await found.slot(MDE, "machines", None)
    assert clock.slept == []


async def test_a_short_window_is_paced_so_a_sequential_burst_waits_a_little_per_call() -> None:
    """UEBA asks one sign-in query per user, one after the other: 5 per 10.25 s is one call
    every 2.05 s."""
    clock = Clock()
    found = budgets(clock)
    sent: list[float] = []
    for _ in range(12):
        await found.slot("entra-id", "query", "sign_ins")
        sent.append(clock.at)
    assert max(clock.slept) == pytest.approx(2.05)
    for start in sent:
        assert sum(1 for t in sent if start <= t < start + 10) <= 5


async def test_a_call_that_cannot_fit_the_wait_is_skipped_and_not_recorded() -> None:
    """An hour's worth of calls in 10 minutes fills the hour's window."""
    clock = Clock()
    found = budgets(clock, max_wait_seconds=5)
    budget = found.budget(MDE, "alerts")
    assert budget is not None
    for _ in range(1500):
        await found.slot(MDE, "alerts", None)
        clock.at += 0.4
    with pytest.raises(RateBudgetSkippedError) as raised:
        await found.slot(MDE, "alerts", None)
    assert raised.value.reason == "budget"
    window = budget.windows[1]
    assert budget.used(window) == 1500


async def test_a_429_closes_the_budget_for_every_caller() -> None:
    """Enrichment's query shares the poll's budget, so it is blocked too."""
    clock = Clock()
    found = budgets(clock, max_wait_seconds=5)
    slot = await found.slot(MDE, "alerts", None)
    slot.throttled(30.0)
    with pytest.raises(RateBudgetSkippedError) as raised:
        await found.slot(MDE, "query", "alerts")
    assert raised.value.reason == "blocked"
    clock.at += 30
    await found.slot(MDE, "alerts", None)


async def test_a_429_without_retry_after_blocks_for_the_default() -> None:
    """The default is the minute window, plus headroom."""
    clock = Clock()
    found = budgets(clock)
    slot = await found.slot(MDE, "alerts", None)
    slot.throttled(None)
    budget = found.budget(MDE, "alerts")
    assert budget is not None
    assert budget.blocked_for() == pytest.approx(60.25)


async def test_extra_pages_are_debited_after_the_call() -> None:
    """A slot's extra pages are debited once."""
    clock = Clock()
    found = budgets(clock)
    slot = await found.slot(MDE, "alerts", None)
    slot.pages(4)
    slot.pages(4)
    budget = found.budget(MDE, "alerts")
    assert budget is not None
    assert budget.used(budget.windows[0]) == 4


def test_the_poll_keeps_to_its_share_spread_over_the_window() -> None:
    """A share of 0.75 is 1,125 of 1,500 reads an hour. The cron ticks every 2 s for an
    hour, and the port records each read it sends."""
    clock = Clock()
    found = budgets(clock)
    budget = found.budget(MDE, "alerts")
    assert budget is not None
    assert budget.poll_interval(0.75) == pytest.approx(3.2, abs=0.001)
    allowed = 0
    for _ in range(1800):
        if budget.poll_allowed(0.75):
            budget.record()
            allowed += 1
        clock.at += 2
    assert 1100 <= allowed <= 1126


def test_the_poll_does_not_read_when_the_window_is_full_or_blocked() -> None:
    """The others filled the hour; inside the hour's headroom it is still full."""
    clock = Clock()
    found = budgets(clock)
    budget = found.budget(MDE, "alerts")
    assert budget is not None
    budget.record(1500)
    assert not budget.poll_allowed(0.75)
    clock.at += 3600.1
    assert not budget.poll_allowed(0.75)
    clock.at += 0.2
    assert budget.poll_allowed(0.75)
    budget.block(30)
    clock.at += 10
    assert not budget.poll_allowed(0.75)


def test_a_redeclared_budget_keeps_its_log_and_a_changed_one_starts_afresh() -> None:
    """A redeclaration that names no events read keeps the events budget."""
    clock = Clock()
    found = budgets(clock)
    budget = found.budget(MDE, "alerts")
    assert budget is not None
    budget.record(10)
    found.configure(MDE, {"list-alerts": ALERTS})
    kept = found.budget(MDE, "alerts")
    assert kept is budget
    assert found.events_budget(MDE) is budget
    tighter = ALERTS.model_copy(update={"windows": ALERTS.windows[:1]})
    found.configure(MDE, {"list-alerts": tighter})
    fresh = found.budget(MDE, "alerts")
    assert fresh is not None
    assert fresh is not budget
    assert fresh.used(fresh.windows[0]) == 0
