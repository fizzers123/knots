"""Acceptance: Jana Meier (jmeier) scores 14 of 100 with the demo's factor list."""

from vibesoar_connector_sdk import Connector, ConnectorRegistry
from vibesoar_worker.ueba import Collector, score_all
from vibesoar_worker.ueba.models import Band, FactorStatus, ScoredUser, Verdict
from vibesoar_worker.ueba.weights import MAX_POINTS, MAX_SCORE

from .fakes import NOW, QueryConnector, demo_suite, file_activity, hr_source

DEMO_FACTORS = [
    ("off_hours_activity", "Off-hours activity", "None in 30 days", 0),
    ("bulk_downloads", "Bulk downloads or staging", "None", 0),
    (
        "unusual_sign_in_location",
        "Unusual sign-in location",
        "No successful sign-ins in 30 days",
        0,
    ),
    ("hr_signals", "HR signals", None, None),
    (
        "malware_on_own_device",
        "Malware on own device",
        "Yes, today: LAPTOP-ZH-0412 (VaultLeech)",
        14,
    ),
]


async def _score(*extra: QueryConnector) -> dict[str, ScoredUser]:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    connectors: list[Connector] = [suite.active_directory, suite.entra_id, suite.defender_endpoint]
    for connector in [*connectors, *extra]:
        await registry.register(connector)
    observations = await Collector(registry).collect(NOW)
    return {s.user_id: s for s in score_all(observations, NOW)}


def test_weights_add_up_to_100() -> None:
    assert sum(MAX_POINTS.values()) == MAX_SCORE == 100


async def test_jana_meier_scores_14_with_the_demo_factor_list() -> None:
    peers = {"jmeier": 214, "msteiner": 180, "rkeller": 90, "avogel": 120, "rhuber": 60}
    connected_without_signals = hr_source([])
    scores = await _score(file_activity(peers), connected_without_signals)
    jana = scores["jmeier"].public

    assert jana.score == 14
    assert jana.max_score == 100
    assert jana.band is Band.LOW
    assert jana.verdict is Verdict.LIKELY_VICTIM
    assert jana.complete
    assert [(f.id, f.label, f.observed, f.points) for f in jana.factors] == DEMO_FACTORS
    assert jana.factors[3].status is FactorStatus.RESTRICTED
    assert jana.peer_group is not None
    assert jana.peer_group.label == "Finance ZH, Zurich"

    restricted = scores["jmeier"].restricted
    assert restricted.score_with_restricted == 14
    assert [(f.id, f.observed, f.points) for f in restricted.factors] == [
        ("hr_signals", "No notice period, no role change", 0)
    ]


async def test_without_file_and_hr_sources_the_score_is_still_14_but_incomplete() -> None:
    jana = (await _score())["jmeier"].public
    assert jana.score == 14
    assert not jana.complete
    statuses = {f.id: f.status for f in jana.factors}
    assert statuses["bulk_downloads"] is FactorStatus.UNAVAILABLE
    assert statuses["hr_signals"] is FactorStatus.RESTRICTED


async def test_the_attackers_failed_sign_in_does_not_count_against_jana() -> None:
    """The scenario's risky sign-in from 203.0.113.88 failed: it is not her behaviour."""
    jana = (await _score())["jmeier"].public
    location = next(f for f in jana.factors if f.id == "unusual_sign_in_location")
    assert location.points == 0


async def test_other_demo_users_score_zero() -> None:
    scores = await _score()
    assert {u: s.public.score for u, s in scores.items() if u != "jmeier"} == {
        "avogel": 0,
        "msteiner": 0,
        "rhuber": 0,
        "rkeller": 0,
    }
