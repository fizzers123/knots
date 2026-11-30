"""FT-022: the risk page's score sources follow the UEBA ``detect`` step provider.

``builtin`` (the default) shows KNOTS Simple UEBA's score and never reads Exabeam's alert
risk; ``builtin+exabeam`` shows both, each with its source, the external one as Exabeam's
alert risk; ``exabeam`` shows only that one. The stored alert risk is what the worker
writes (``vibesoar_worker.ueba.external``), built here with the worker's own code.
"""

from datetime import timedelta

import httpx
import pytest
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.ueba_risk import providers as api
from vibesoar_api.ueba_risk.scores import alert_risk_score
from vibesoar_api.ueba_risk.stored import EXTERNAL_ATTRIBUTE, StoredAlertRisk, stored_alert_risk
from vibesoar_contracts.enums import Capability, Step
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.silver import RiskAlertRecord
from vibesoar_contracts.ueba import RiskBand, RiskScoredByKind, RiskScoreMode, UserRisk
from vibesoar_db.models import Entity, StepProvider
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiler import (
    baseline_documents,
    compile_baseline,
    compile_connectors,
)
from vibesoar_worker.ueba.external import alert_risks
from vibesoar_worker.ueba.providers import ALERT_RISK_PRODUCTS, choice_of

from .conftest import NOW, USER, Caller

RISK = f"{API_PREFIX}/ueba/users/u10227/risk"
CASES = f"{API_PREFIX}/ueba/users/u10227/cases"
BOTH = "builtin+exabeam"
ALERT_NAME = "Multiple Anomalies"
REASON = "Exabeam flags the departing relationship manager's sign-ins."


def _alert(alert_id: str, score: int, hours: float, priority: str | None) -> RiskAlertRecord:
    return RiskAlertRecord.model_validate(
        {
            "sourceId": "exabeam",
            "alertId": alert_id,
            "userId": USER,
            "riskScore": score,
            "priority": priority,
            "alertName": ALERT_NAME,
            "createdAt": (NOW - timedelta(hours=hours)).isoformat(),
            "rules": [
                {"ruleId": "r-1", "name": "First access from a new country", "riskScore": 40},
                {"ruleId": "r-2", "name": "Abnormal file share access", "riskScore": 30},
            ],
        }
    )


def exabeam_entry(
    score: int = 82, priority: str | None = "HIGH", *, second: bool = True
) -> dict[str, JsonValue]:
    """``uebaExternal`` as the worker stores it."""
    alerts = [_alert("ex-1", score, 30, priority)]
    if second:
        alerts.append(_alert("ex-2", 40, 60, "MEDIUM"))
    risks = alert_risks(alerts, "exabeam", NOW)
    return {"exabeam": risks["u10227"].model_dump(mode="json", by_alias=True)}


async def _as_owner(session: AsyncSession, *, provider: str | None, entry: JsonValue) -> None:
    await session.execute(text("RESET ROLE"))
    if provider is not None:
        session.add(StepProvider(capability=Capability.UEBA, step=Step.DETECT, provider=provider))
    row = await session.get(Entity, USER)
    assert row is not None
    row.attributes = {**row.attributes, EXTERNAL_ATTRIBUTE: entry}
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def _risk(client: httpx.AsyncClient) -> tuple[UserRisk, str]:
    response = await client.get(RISK)
    assert response.status_code == 200, response.text
    return UserRisk.model_validate(response.json()), response.text


def test_the_api_reads_the_same_sources_as_the_worker() -> None:
    assert api.ALERT_RISK_PRODUCTS == ALERT_RISK_PRODUCTS
    for provider in ("builtin", BOTH, "exabeam", "sentinel-ueba", "builtin+sentinel-ueba"):
        worker = choice_of(provider)
        shown = api.sources_of(provider)
        assert shown.score == (worker.builtin or worker.overlay is not None), provider
        assert shown.alert_risk == worker.alert_risk, provider


async def test_the_loaded_version_decides_before_the_table(session: AsyncSession) -> None:
    """Before the first activation the table decides; once version 1 is loaded, it does."""
    await _as_owner(session, provider="exabeam", entry={})
    assert await api.ueba_provider(session) == "exabeam"
    with use_connectors(compile_baseline()):
        assert await api.ueba_provider(session) == "builtin"
    both = compile_connectors(
        {
            **baseline_documents(),
            "providers": baseline_documents()["providers"]
            .decode()
            .replace("ueba: { detect: builtin,", f"ueba: {{ detect: {BOTH},")
            .encode(),
        }
    )
    with use_connectors(both):
        assert await api.ueba_provider(session) == BOTH


@pytest.mark.parametrize("provider", [None, "builtin"], ids=["no-row", "builtin"])
async def test_with_builtin_only_knots_simple_ueba_is_shown(
    client: httpx.AsyncClient, session: AsyncSession, provider: str | None
) -> None:
    await _as_owner(session, provider=provider, entry=exabeam_entry())
    risk, body = await _risk(client)
    assert [(s.provider, s.mode) for s in risk.scores] == [("builtin", RiskScoreMode.BUILTIN)]
    assert ALERT_NAME not in body
    assert "alert_risk" not in body


async def test_with_both_the_page_shows_both_scores_and_which_is_which(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    await _as_owner(session, provider=BOTH, entry=exabeam_entry())
    for who in ("rkeller", "pfrei"):
        caller.use(who)
        risk, _ = await _risk(client)
        builtin, external = risk.scores
        assert (builtin.provider, builtin.mode, builtin.score) == (
            "builtin",
            RiskScoreMode.BUILTIN,
            62,
        )
        assert builtin.history, "KNOTS Simple UEBA keeps its history"
        assert (external.provider, external.mode) == ("exabeam", RiskScoreMode.ALERT_RISK)
        assert (external.score, external.max_score, external.band) == (82, 100, RiskBand.HIGH)
        assert external.scored_by.kind is RiskScoredByKind.PRODUCT
        assert external.scored_by.connector_id == "exabeam"
        assert external.verdict is None
        assert external.restricted is None
        assert external.history == []
        assert [(f.id, f.label, f.points) for f in external.factors] == [
            ("alert_1", ALERT_NAME, 82),
            ("alert_2", ALERT_NAME, 40),
        ]
        first = external.factors[0]
        assert first.evidence == {"riskScore": 82, "rules": 2, "techniques": 0}
        assert first.observed is not None
        assert "First access from a new country" in first.observed


async def test_an_unreadable_alert_risk_is_no_score(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    entry = exabeam_entry()
    broken = entry["exabeam"]
    assert isinstance(broken, dict)
    await _as_owner(session, provider=BOTH, entry={"exabeam": {**broken, "mode": "overlay"}})
    risk, _ = await _risk(client)
    assert [s.provider for s in risk.scores] == ["builtin"]


async def test_with_exabeam_only_its_alert_risk_is_shown_and_opens_the_case(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _as_owner(session, provider="exabeam", entry=exabeam_entry())
    risk, _ = await _risk(client)
    assert [(s.provider, s.mode) for s in risk.scores] == [("exabeam", RiskScoreMode.ALERT_RISK)]
    response = await client.post(CASES, json={"reason": REASON})
    assert response.status_code == 201, response.text
    ticket = response.json()
    assert ticket["title"] == (
        "UEBA alert risk (exabeam): possible account compromise of Demo Employee C (u10227), "
        "highest alert 82 of 100 (high)"
    )
    assert (ticket["type"], ticket["assignmentGroupId"]) == ("incident", "soc-l2")
    assert "exabeam's alert risk" in ticket["descriptionMd"]
    assert "| Alert | Points | Weight | Observed |" in ticket["descriptionMd"]
    assert ticket["priority"] == "high"


async def test_with_exabeam_only_and_no_alert_there_is_no_score(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _as_owner(session, provider="exabeam", entry={})
    risk, _ = await _risk(client)
    assert risk.scores == []
    assert (await client.post(CASES, json={"reason": REASON})).status_code == 409


def _stored(score: int, priority: str | None) -> StoredAlertRisk:
    found = stored_alert_risk(exabeam_entry(score, priority, second=False), "exabeam")
    assert found is not None
    return found


def test_a_product_score_above_100_is_capped_on_the_page_and_kept_in_the_evidence() -> None:
    page = alert_risk_score(_stored(150, "CRITICAL"))
    assert (page.score, page.band) == (100, RiskBand.HIGH)
    assert page.factors[0].points == 100
    assert page.factors[0].evidence is not None
    assert page.factors[0].evidence["riskScore"] == 150


@pytest.mark.parametrize(
    ("score", "priority", "band"),
    [
        (82, "LOW", RiskBand.LOW),
        (10, "HIGH", RiskBand.HIGH),
        (40, "MEDIUM", RiskBand.MEDIUM),
        (82, None, RiskBand.HIGH),
        (10, None, RiskBand.LOW),
    ],
)
def test_the_band_is_the_products_priority_else_the_score(
    score: int, priority: str | None, band: RiskBand
) -> None:
    assert alert_risk_score(_stored(score, priority)).band is band


def test_only_the_named_products_entry_is_read() -> None:
    entry = exabeam_entry()
    assert stored_alert_risk(entry, "another-product") is None
    assert stored_alert_risk({"another-product": entry["exabeam"]}, "another-product") is None
