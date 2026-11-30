"""FT-022: the UEBA score source, built in, Exabeam, or both.

- with ``builtin`` (version 1 of the ``connectors`` domain) nothing reads Exabeam's data;
- with ``builtin+exabeam`` both are stored, each under its own key, never blended;
- with ``exabeam`` only Exabeam's alert risk;
- the switch is a ``wider`` line of the ``connectors`` domain and needs the owner approval
  in its promotion gate.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from structlog.testing import capture_logs

from vibesoar_connector_sdk import Connector, ConnectorRegistry
from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
)
from vibesoar_contracts.enums import Capability, Role, Step
from vibesoar_contracts.silver import RiskAlertRecord
from vibesoar_db import models as db
from vibesoar_policy.config.connectors import impact
from vibesoar_policy.config.connectors.active import use_connectors
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import (
    baseline_documents,
    compile_baseline,
    compile_connectors,
)
from vibesoar_policy.config.domains import diff_report, spec_for
from vibesoar_policy.config.gate import (
    ConfigVersionFacts,
    ImpactFacts,
    OwnerApprovalFacts,
    PromoteConfirmation,
    SuiteRunFacts,
    config_promotion_allowed,
)
from vibesoar_policy.model import Actor
from vibesoar_worker.ueba import Mode, UebaService
from vibesoar_worker.ueba.external import (
    EXTERNAL_RISK,
    MAX_ALERTS,
    WINDOW_DAYS,
    ExternalRiskGold,
    alert_risks,
)
from vibesoar_worker.ueba.models import EXTERNAL_ATTRIBUTE, UEBA_ATTRIBUTE
from vibesoar_worker.ueba.providers import ProviderChoice, choice_of

from .fakes import NOW, demo_suite

Sessions = async_sessionmaker[AsyncSession]
BOTH = "builtin+exabeam"


def alert(
    login: str,
    alert_id: str,
    score: int,
    *,
    hours: float = 30,
    priority: str | None = "HIGH",
    source: str = "exabeam",
    rules: int = 2,
) -> RiskAlertRecord:
    return RiskAlertRecord.model_validate(
        {
            "sourceId": source,
            "alertId": alert_id,
            "userId": f"user:{login}",
            "riskScore": score,
            "priority": priority,
            "alertName": "Multiple Anomalies",
            "createdAt": (NOW - timedelta(hours=hours)).isoformat(),
            "useCases": ["Compromised Credentials"],
            "techniques": [],
            "rules": [
                {"ruleId": f"r-{alert_id}-{n}", "name": f"Rule {n}", "riskScore": 10}
                for n in range(rules)
            ],
        }
    )


ALERTS = (
    alert("jmeier", "ex-1", 82, hours=30, priority="HIGH"),
    alert("jmeier", "ex-2", 40, hours=60, priority="MEDIUM"),
    alert("rhuber", "ex-3", 35, hours=10, priority="LOW"),
)


@dataclass
class FakeGold:
    """UEBA's Gold ``external_risk``; counts every read."""

    records: Sequence[RiskAlertRecord] = ALERTS
    is_degraded: bool = False
    reads: list[str] = field(default_factory=list)

    async def external_risk(self) -> Sequence[RiskAlertRecord]:
        self.reads.append(EXTERNAL_RISK)
        return self.records

    async def degraded(self, source: str, now: datetime) -> bool:
        self.reads.append(f"degraded:{source}")
        return self.is_degraded


@dataclass
class Source:
    """The service's external source: records whether it was ever asked."""

    gold: FakeGold | None = field(default_factory=FakeGold)
    asked: int = 0

    async def __call__(self) -> ExternalRiskGold | None:
        self.asked += 1
        return self.gold


def with_ueba(provider: str) -> CompiledConnectors:
    files = baseline_documents()
    providers = files["providers"].decode()
    old = "ueba: { detect: builtin,"
    assert old in providers
    files["providers"] = providers.replace(old, f"ueba: {{ detect: {provider},").encode()
    return compile_connectors(files)


async def _service(sessions: Sessions, source: Source) -> UebaService:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    connectors: list[Connector] = [suite.active_directory, suite.entra_id, suite.defender_endpoint]
    for connector in connectors:
        await registry.register(connector)
    return UebaService(sessions, registry, now=lambda: NOW, external=source)


async def _attributes(sessions: Sessions, entity_id: str) -> dict[str, object]:
    async with sessions() as session:
        row = await session.get(db.Entity, entity_id)
        assert row is not None
        return dict(row.attributes)


@pytest.mark.parametrize(
    ("provider", "choice"),
    [
        ("builtin", ProviderChoice("builtin", builtin=True)),
        (BOTH, ProviderChoice(BOTH, builtin=True, alert_risk=("exabeam",))),
        ("exabeam", ProviderChoice("exabeam", alert_risk=("exabeam",))),
        ("sentinel-ueba", ProviderChoice("sentinel-ueba", overlay="sentinel-ueba")),
        (
            "builtin+sentinel-ueba",
            ProviderChoice("builtin+sentinel-ueba", builtin=True, unsupported=("sentinel-ueba",)),
        ),
    ],
)
def test_the_provider_decides_the_sources(provider: str, choice: ProviderChoice) -> None:
    assert choice_of(provider) == choice


def test_the_alert_risk_is_exabeams_highest_alert_in_the_window() -> None:
    old = alert("jmeier", "ex-old", 99, hours=24 * (WINDOW_DAYS + 1))
    other = alert("jmeier", "other-1", 95, source="another-product")
    risks = alert_risks([*ALERTS, old, other], "exabeam", NOW)
    assert sorted(risks) == ["jmeier", "rhuber"]
    jana = risks["jmeier"]
    assert (jana.score, jana.priority, jana.alert_count) == (82, "HIGH", 2)
    assert [a.alert_id for a in jana.alerts] == ["ex-1", "ex-2"]
    assert (jana.alerts[0].rules, jana.alerts[0].rule_names) == (2, ["Rule 0", "Rule 1"])
    assert jana.source == "exabeam"
    assert jana.mode == "alert_risk"


def test_the_number_is_the_products_own_and_the_alerts_are_capped() -> None:
    many = [alert("jmeier", f"ex-{n}", 150 if n == 0 else n, hours=n + 1) for n in range(30)]
    risk = alert_risks(many, "exabeam", NOW)["jmeier"]
    products_own_score = 150
    assert risk.score == products_own_score
    assert risk.alert_count == 30
    assert len(risk.alerts) == MAX_ALERTS
    assert risk.alerts[0].alert_id == "ex-0"


@pytest.mark.parametrize("bound", [False, True], ids=["before-activation", "version-1"])
async def test_with_builtin_nothing_reads_exabeams_data(sessions: Sessions, bound: bool) -> None:
    source = Source()
    service = await _service(sessions, source)
    if bound:
        assert compile_baseline().provider_for(Capability.UEBA, Step.DETECT) == "builtin"
        with use_connectors(compile_baseline()):
            summary = await service.run()
    else:
        summary = await service.run()
    assert (summary.mode, summary.provider) == (Mode.BUILTIN, "builtin")
    assert source.asked == 0
    assert source.gold is not None
    assert source.gold.reads == []
    assert summary.external_stored == summary.external_removed == []
    async with sessions() as session:
        rows = list(await session.scalars(select(db.Entity)))
    assert rows
    assert all(EXTERNAL_ATTRIBUTE not in r.attributes for r in rows)
    assert all("exabeam" not in r.sources for r in rows)


async def test_with_builtin_a_stale_alert_risk_is_left_alone_and_unread(
    sessions: Sessions,
) -> None:
    source = Source()
    service = await _service(sessions, source)
    with use_connectors(with_ueba(BOTH)):
        await service.run()
    assert source.asked == 1
    source.gold = FakeGold(records=())
    await service.run()
    assert source.asked == 1
    assert EXTERNAL_ATTRIBUTE in await _attributes(sessions, "user:jmeier")


async def test_with_both_each_source_is_stored_under_its_own_key(sessions: Sessions) -> None:
    """Logs and events carry counts and ids only, never a score or an alert's name."""
    source = Source()
    service = await _service(sessions, source)
    with capture_logs() as logs, use_connectors(with_ueba(BOTH)):
        summary = await service.run()
    assert (summary.mode, summary.provider) == (Mode.BUILTIN, BOTH)
    assert sorted(summary.external_stored) == ["user:jmeier", "user:rhuber"]
    assert summary.degraded == []
    jana = await _attributes(sessions, "user:jmeier")
    builtin = jana[UEBA_ATTRIBUTE]
    assert isinstance(builtin, dict)
    assert (builtin["mode"], builtin["source"]) == ("builtin", "ueba")
    external = jana[EXTERNAL_ATTRIBUTE]
    assert isinstance(external, dict)
    assert set(external) == {"exabeam"}
    exabeam = external["exabeam"]
    assert isinstance(exabeam, dict)
    assert (exabeam["mode"], exabeam["source"], exabeam["score"]) == ("alert_risk", "exabeam", 82)
    assert exabeam["priority"] == "HIGH"
    text = json.dumps([dict(e) for e in logs], default=str)
    assert "Multiple Anomalies" not in text
    async with sessions() as session:
        events = list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.aggregate_id == "user:jmeier")
            )
        )
    assert {"source": "exabeam", "created": False, "aliasesAdded": 0} in [e.payload for e in events]
    assert "Multiple Anomalies" not in json.dumps([e.payload for e in events])


async def test_a_rerun_writes_nothing_and_a_user_without_alerts_loses_the_entry(
    sessions: Sessions,
) -> None:
    source = Source()
    service = await _service(sessions, source)
    with use_connectors(with_ueba(BOTH)):
        await service.run()
        again = await service.run()
        assert again.external_stored == again.external_removed == []
        source.gold = FakeGold(records=ALERTS[:2])
        later = await service.run()
    assert later.external_removed == ["user:rhuber"]
    assert EXTERNAL_ATTRIBUTE not in await _attributes(sessions, "user:rhuber")
    assert EXTERNAL_ATTRIBUTE in await _attributes(sessions, "user:jmeier")


@pytest.mark.parametrize("gold", [None, FakeGold(is_degraded=True)], ids=["no-gold", "degraded"])
async def test_unavailable_gold_degrades_exabeam_only(
    sessions: Sessions, gold: FakeGold | None
) -> None:
    with use_connectors(with_ueba(BOTH)):
        await (await _service(sessions, Source())).run()
        summary = await (await _service(sessions, Source(gold=gold))).run()
    assert summary.degraded == ["exabeam"]
    assert summary.external_removed == []
    jana = await _attributes(sessions, "user:jmeier")
    assert EXTERNAL_ATTRIBUTE in jana, "the previous alert risk stays"
    assert UEBA_ATTRIBUTE in jana, "the built-in score is unaffected"


async def test_with_exabeam_only_knots_simple_ueba_does_not_run(sessions: Sessions) -> None:
    source = Source()
    service = await _service(sessions, source)
    with use_connectors(with_ueba("exabeam")):
        summary = await service.run()
    assert (summary.mode, summary.provider) == (Mode.ALERT_RISK, "exabeam")
    assert summary.stored == summary.requested == []
    assert sorted(summary.external_stored) == ["user:jmeier", "user:rhuber"]
    jana = await _attributes(sessions, "user:jmeier")
    assert UEBA_ATTRIBUTE not in jana
    assert EXTERNAL_ATTRIBUTE in jana
    async with sessions() as session:
        assert await session.scalar(select(db.Decision.id).limit(1)) is None


ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))
GATE_NOW = datetime.fromisoformat("2026-11-13T09:00:00+00:00")


def _facts(
    after: CompiledConnectors, approvals: tuple[OwnerApprovalFacts, ...] = ()
) -> ConfigVersionFacts:
    spec = spec_for(ConfigDomainId.CONNECTORS)
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000022",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=after,
        now=GATE_NOW,
    )
    digest = after.sha256()
    return ConfigVersionFacts(
        domain=ConfigDomainId.CONNECTORS,
        version=2,
        commit_sha="c" * 40,
        compiled_sha256=digest,
        status=ConfigVersionStatus.IN_TEST,
        author_id="admin1",
        deployed_by="admin1",
        prod_version=1,
        suite_run=SuiteRunFacts(
            compiled_sha256=digest,
            guardrails_passed=True,
            cases_changed=("ueba-detects-builtin",),
        ),
        impact=ImpactFacts(
            sha256=report.report_sha256,
            against_version=1,
            directory_synced_at=report.directory_synced_at,
            wider=report.wider,
            narrower=report.narrower,
        ),
        owner_approvals=approvals,
        justification="UEBA shows Exabeam's alert risk next to KNOTS Simple UEBA (CISO office).",
        shadow_not_applicable=spec.shadow.reason if spec.shadow else None,
    )


def _confirm(facts: ConfigVersionFacts) -> PromoteConfirmation:
    assert facts.impact is not None
    return PromoteConfirmation(
        commit_sha=facts.commit_sha,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
        reviewed_shadow_evaluation_ids=frozenset(),
        justification="Promoted after review of the impact report by the second admin.",
    )


@pytest.mark.parametrize("provider", [BOTH, "exabeam"])
def test_the_switch_is_a_wider_step_provider_line(provider: str) -> None:
    (line,) = impact.structural_diff(compile_baseline(), with_ueba(provider))
    assert (line.area, line.path, line.before, line.after, line.direction) == (
        ImpactArea.STEP_PROVIDER,
        "providers.capabilities.ueba.detect",
        "builtin",
        provider,
        ImpactDirection.WIDER,
    )
    back = impact.structural_diff(with_ueba(provider), compile_baseline())
    assert [(b.after, b.direction) for b in back] == [("builtin", ImpactDirection.WIDER)]


def test_the_switch_needs_the_owner_approval() -> None:
    after = with_ueba(BOTH)
    facts = _facts(after)
    gate = config_promotion_allowed(ADMIN2, facts, _confirm(facts))
    assert not gate.allowed
    assert gate.refusal is ConfigGateRefusal.OWNER_APPROVAL_MISSING
    assert facts.impact is not None
    owner = OwnerApprovalFacts(
        approval_id="00000000-0000-4000-8000-0000000000a1",
        approver_id="ciso1",
        approver_roles=frozenset({Role.APPROVER}),
        approver_in_owner_group=True,
        compiled_sha256=after.sha256(),
        impact_sha256=facts.impact.sha256,
    )
    approved = _facts(after, (owner,))
    gate = config_promotion_allowed(ADMIN2, approved, _confirm(approved))
    assert gate.allowed, gate.checks
    checks = {c.name: c for c in gate.checks}
    assert not checks[ConfigGateCheckName.OWNER_APPROVAL].waived
    stale = _facts(
        after,
        (
            OwnerApprovalFacts(
                approval_id="00000000-0000-4000-8000-0000000000a2",
                approver_id="ciso1",
                approver_roles=frozenset({Role.APPROVER}),
                approver_in_owner_group=True,
                compiled_sha256=with_ueba("exabeam").sha256(),
                impact_sha256=facts.impact.sha256,
            ),
        ),
    )
    assert config_promotion_allowed(ADMIN2, stale, _confirm(stale)).refusal is (
        ConfigGateRefusal.OWNER_APPROVAL_MISSING
    )
