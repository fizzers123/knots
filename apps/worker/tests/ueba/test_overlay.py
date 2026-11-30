"""Overlay mode: scores imported from an external UEBA connector."""

import pytest

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.base import JsonValue
from vibesoar_worker.ueba import Collector, Mode, OverlayImporter, OverlayProviderError
from vibesoar_worker.ueba.models import FactorStatus

from .fakes import NOW, QueryConnector, demo_suite

JANA: dict[str, JsonValue] = {
    "userId": "jmeier",
    "score": 30,
    "computedAt": "2026-10-27T08:00:00Z",
    "factors": [
        {"id": "malware_on_own_device", "label": "Malware on own device", "points": 14},
        {
            "id": "hr_watchlist",
            "label": "HR watchlist",
            "observed": "On watchlist",
            "points": 16,
            "restricted": True,
        },
    ],
}


async def _run(provider: QueryConnector) -> tuple[ConnectorRegistry, list[str]]:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    await registry.register(suite.active_directory)
    await registry.register(suite.entra_id)
    await registry.register(provider)
    users = await Collector(registry).directory_users()
    return registry, [u.user_id for u in users]


async def test_imports_external_scores_and_keeps_restricted_factors_out_of_public() -> None:
    provider = QueryConnector("sentinel-ueba", {"ueba_score": [JANA]})
    registry, _ = await _run(provider)
    users = await Collector(registry).directory_users()
    result = await OverlayImporter(registry, "sentinel-ueba").run(users, NOW)

    assert [s.user_id for s in result.scored] == ["jmeier"]
    assert result.skipped == ["avogel", "msteiner", "rhuber", "rkeller"]
    jana = result.scored[0]
    assert (jana.public.mode, jana.public.source, jana.public.score) == (
        Mode.OVERLAY,
        "sentinel-ueba",
        14,
    )
    assert [(f.id, f.status) for f in jana.public.factors] == [
        ("malware_on_own_device", FactorStatus.OBSERVED),
        ("hr_watchlist", FactorStatus.RESTRICTED),
    ]
    assert "On watchlist" not in jana.public.model_dump_json()
    assert jana.restricted.score_with_restricted == 30
    assert [f.observed for f in jana.restricted.factors] == ["On watchlist"]
    assert jana.public.peer_group is not None


@pytest.mark.parametrize(
    "bad",
    [
        {**JANA, "score": 140},
        {**JANA, "unexpected": True},
        {**JANA, "userId": "msteiner"},
    ],
    ids=["score-above-100", "unexpected-field", "a-score-for-someone-else"],
)
async def test_invalid_external_scores_are_skipped(bad: dict[str, JsonValue]) -> None:
    provider = QueryConnector("sentinel-ueba", {"ueba_score": [bad]})
    registry, _ = await _run(provider)
    users = [u for u in await Collector(registry).directory_users() if u.user_id == "jmeier"]
    result = await OverlayImporter(registry, "sentinel-ueba").run(users, NOW)
    assert result.scored == []
    assert result.skipped == ["jmeier"]


async def test_provider_outage_skips_everyone_and_reports_degraded() -> None:
    provider = QueryConnector("sentinel-ueba", {"ueba_score": [JANA]}, fail=True)
    registry, logins = await _run(provider)
    users = await Collector(registry).directory_users()
    result = await OverlayImporter(registry, "sentinel-ueba").run(users, NOW)
    assert result.scored == []
    assert result.skipped == sorted(logins)
    assert result.degraded == ["sentinel-ueba"]


async def test_entra_identity_protection_as_provider() -> None:
    """After the scenario Entra rates jmeier high risk (leaked credentials)."""
    registry, _ = await _run(QueryConnector("unused", {"x": []}))
    users = await Collector(registry).directory_users()
    result = await OverlayImporter(registry, "entra-id").run(users, NOW)
    scores = {s.user_id: s.public.score for s in result.scored}
    assert scores == {"avogel": 0, "jmeier": 80, "msteiner": 0, "rhuber": 0, "rkeller": 0}
    jana = next(s for s in result.scored if s.user_id == "jmeier")
    assert jana.public.factors[0].observed == "Risk level high, state atRisk, leakedCredentials"


async def test_unknown_or_unsuitable_provider_is_refused() -> None:
    registry, _ = await _run(QueryConnector("unused", {"x": []}))
    with pytest.raises(OverlayProviderError):
        await OverlayImporter(registry, "exabeam").run([], NOW)
    with pytest.raises(OverlayProviderError):
        await OverlayImporter(registry, "active-directory").run([], NOW)
