"""Scenario engine: replays a demo timeline into the mocks, then reads it back through the SDK.

The replay writes into the mocks through their simulation hooks, the way the real products
would record what happened. Collection then goes through a ``ConnectorRegistry`` and the
SDK runners, exactly as the worker would, so a failure injected into one mock only
degrades that connector's part of the result.
"""

import asyncio
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from pydantic import AwareDatetime, Field

from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorEvent,
    ConnectorRegistry,
    SecretsProvider,
)
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.base import Clock, Payload, iso, utcnow
from vibesoar_connectors_mock.suite import MockSuite, build_suite
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.entities import Edge, Entity
from vibesoar_contracts.enums import EdgeKind, EntityKind
from vibesoar_contracts.ids import entity_kind_of
from vibesoar_contracts.platform import ConnectorStatus

Sleep = Callable[[float], Awaitable[None]]
StepHook = Callable[["StepRecord"], None]

DEFENDER_ALERT_ID = "da638662145103912345_1827364591"


@dataclass(frozen=True)
class ScenarioStep:
    offset: timedelta
    connector_id: str
    title: str
    apply: Callable[[MockSuite, datetime, datetime], None]
    """``apply(suite, at, start)``: write this step into the mocks."""


@dataclass(frozen=True)
class Scenario:
    id: str
    ticket_id: str
    title: str
    steps: tuple[ScenarioStep, ...]
    edges: tuple[Edge, ...]

    @property
    def duration(self) -> timedelta:
        return max((step.offset for step in self.steps), default=timedelta(0))


class StepRecord(ContractModel):
    offset_seconds: float = Field(ge=0)
    at: AwareDatetime
    connector_id: str
    title: str


class ConnectorOutput(ContractModel):
    connector_id: str
    events: list[ConnectorEvent] = Field(default_factory=list)
    inventory_count: int = 0
    error: str | None = None


class ScenarioResult(ContractModel):
    """Everything the scenario produced, read back through the connectors."""

    scenario: str
    ticket_id: str
    title: str
    speed: float
    started_at: AwareDatetime
    finished_at: AwareDatetime
    steps: list[StepRecord]
    alert: ConnectorEvent | None
    outputs: list[ConnectorOutput]
    connectors: list[ConnectorStatus]
    entities: list[Entity]
    edges: list[Edge]
    degraded: list[str]


def _s(minutes: int, seconds: int = 0) -> timedelta:
    return timedelta(minutes=minutes, seconds=seconds)


def _deliver_jmeier(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.defender_office.deliver(
        "mdo-evt-00001", demo.MAIL_ID, at, demo.upn("jmeier"), demo.MAIL_NETWORK_ID
    )


def _deliver_msteiner(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.defender_office.deliver(
        "mdo-evt-00002", demo.MAIL_ID_2, at, demo.upn("msteiner"), demo.MAIL_NETWORK_ID_2
    )


def _open_zip(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.defender_endpoint.record_device_event(
        "mde-evt-00001",
        demo.LAPTOP,
        at,
        [demo.PROCESS_7ZIP, demo.FILE_ZIP, demo.APP_7ZIP, demo.user_id("jmeier")],
        {
            "actionType": "FileCreated",
            "fileName": demo.EXE_NAME,
            "folderPath": "C:\\Users\\jmeier\\AppData\\Local\\Temp\\7zO4A21.tmp",
            "sha256": demo.EXE_SHA256,
            "initiatingProcessFileName": "7zFM.exe",
            "initiatingProcessVersionInfoProductVersion": "24.07",
            "initiatingProcessId": 5124,
            "initiatingProcessAccountName": "jmeier",
            "archive": demo.ZIP_NAME,
            "zoneIdentifierPropagated": False,
        },
    )


def _run_stealer(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.defender_endpoint.record_device_event(
        "mde-evt-00002",
        demo.LAPTOP,
        at,
        [demo.PROCESS_STEALER, demo.FILE_EXE, demo.user_id("jmeier")],
        {
            "actionType": "ProcessCreated",
            "fileName": demo.EXE_NAME,
            "sha256": demo.EXE_SHA256,
            "processId": 6420,
            "processCommandLine": f'"{demo.EXE_NAME}"',
            "initiatingProcessFileName": "7zFM.exe",
            "initiatingProcessId": 5124,
            "accountName": "jmeier",
        },
    )


def _steal(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.defender_endpoint.record_device_event(
        "mde-evt-00003",
        demo.LAPTOP,
        at,
        [demo.PROCESS_STEALER],
        {
            "actionType": "SensitiveFileRead",
            "fileName": "Login Data",
            "folderPath": "C:\\Users\\jmeier\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default",
            "initiatingProcessFileName": demo.EXE_NAME,
            "initiatingProcessId": 6420,
        },
    )


def _to_proxy(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.fortigate.log_traffic(
        "fgt-evt-00001",
        at,
        demo.RULE_12,
        (demo.LAPTOP, demo.LAPTOP_IP),
        (f"ip:{demo.PROXY_IP}", demo.PROXY_IP),
        8080,
        "HTTPS.BROWSER",
        48_211,
    )


def _proxy_to_c2(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.fortigate.log_traffic(
        "fgt-evt-00002",
        at,
        demo.RULE_40,
        (f"ip:{demo.PROXY_IP}", demo.PROXY_IP),
        (f"ip:{demo.C2_IP}", demo.C2_IP),
        443,
        "HTTPS",
        51_734,
    )
    suite.defender_endpoint.record_device_event(
        "mde-evt-00004",
        demo.LAPTOP,
        at,
        [demo.PROCESS_STEALER, f"ip:{demo.C2_IP}", f"domain:{demo.C2_DOMAIN}"],
        {
            "actionType": "ConnectionSuccess",
            "remoteUrl": f"https://{demo.C2_DOMAIN}/api/v2/gate",
            "remoteIP": demo.C2_IP,
            "remotePort": 443,
            "proxyIP": demo.PROXY_IP,
            "initiatingProcessFileName": demo.EXE_NAME,
            "initiatingProcessId": 6420,
        },
    )


def _smb_to_finance(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.fortigate.log_traffic(
        "fgt-evt-00003",
        at,
        demo.RULE_88,
        (demo.LAPTOP, demo.LAPTOP_IP),
        (demo.FILE_SERVER, demo.FILE_SERVER_IP),
        445,
        "SMB",
        3_912,
    )


def _alert(suite: MockSuite, at: datetime, start: datetime) -> None:
    suite.defender_endpoint.raise_alert(
        DEFENDER_ALERT_ID,
        demo.LAPTOP,
        at,
        [
            demo.user_id("jmeier"),
            demo.PROCESS_STEALER,
            demo.FILE_EXE,
            demo.FILE_ZIP,
            f"ip:{demo.C2_IP}",
            f"domain:{demo.C2_DOMAIN}",
            demo.MAIL_ID,
        ],
        {
            "id": DEFENDER_ALERT_ID,
            "incidentId": 48213,
            "title": "Information stealing malware communicating with a known C2 server",
            "severity": "High",
            "status": "New",
            "category": "CredentialAccess",
            "detectionSource": "WindowsDefenderAtp",
            "threatFamilyName": demo.MALWARE_FAMILY,
            "firstEventTime": iso(start + _s(6, 10)),
            "lastEventTime": iso(start + _s(7, 6)),
            "mitreTechniques": ["T1566.001", "T1553.005", "T1555.003", "T1071.001"],
            "relatedUser": {"userName": "jmeier", "domainName": demo.NETBIOS},
            "evidence": [
                {"entityType": "User", "accountName": "jmeier", "domainName": demo.NETBIOS},
                {"entityType": "MailMessage", "networkMessageId": demo.MAIL_NETWORK_ID},
                {"entityType": "File", "fileName": demo.ZIP_NAME, "sha256": demo.ZIP_SHA256},
                {"entityType": "File", "fileName": demo.EXE_NAME, "sha256": demo.EXE_SHA256},
                {"entityType": "Process", "processId": 6420, "fileName": demo.EXE_NAME},
                {"entityType": "Ip", "ipAddress": demo.C2_IP},
                {"entityType": "Url", "url": f"https://{demo.C2_DOMAIN}/api/v2/gate"},
            ],
        },
    )


def _isolate(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.defender_endpoint.auto_isolate(
        demo.LAPTOP, at, f"Automated containment for alert {DEFENDER_ALERT_ID}"
    )


def _sandbox(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.anyrun.complete_demo_analysis("anyrun-evt-00001", at)


def _risky_sign_in(suite: MockSuite, at: datetime, _start: datetime) -> None:
    suite.entra_id.record_sign_in(
        "entra-signin-00001",
        "jmeier",
        at,
        demo.ATTACKER_SIGNIN_IP,
        success=False,
        risk="high",
        location="unknown (anonymised network)",
    )


def _edge(source: str, target: str, kind: EdgeKind, *sources: str) -> Edge:
    return Edge.model_validate({"from": source, "to": target, "kind": kind, "sources": sources})


SEC_INC_48213 = Scenario(
    id="sec-inc-48213",
    ticket_id=demo.INCIDENT_TICKET_ID,
    title="Credential stealer on LAPTOP-ZH-0412, contained by Defender",
    steps=(
        ScenarioStep(
            _s(0), "defender-office", "Phishing mail delivered to jmeier", _deliver_jmeier
        ),
        ScenarioStep(
            _s(0, 40), "defender-office", "Same campaign delivered to msteiner", _deliver_msteiner
        ),
        ScenarioStep(
            _s(6, 10), "defender-endpoint", "ZIP opened with vulnerable 7-Zip 24.07", _open_zip
        ),
        ScenarioStep(_s(6, 25), "defender-endpoint", "Credential stealer started", _run_stealer),
        ScenarioStep(_s(6, 40), "defender-endpoint", "Browser credential store read", _steal),
        ScenarioStep(_s(7, 5), "fortigate", "Laptop to proxy (rule #12)", _to_proxy),
        ScenarioStep(_s(7, 6), "fortigate", "Proxy to C2 203.0.113.47 (rule #40)", _proxy_to_c2),
        ScenarioStep(_s(7, 30), "fortigate", "SMB to FS-ZH01 allowed by rule #88", _smb_to_finance),
        ScenarioStep(_s(8), "defender-endpoint", "Defender alert raised", _alert),
        ScenarioStep(_s(8, 45), "defender-endpoint", "Defender isolated LAPTOP-ZH-0412", _isolate),
        ScenarioStep(_s(9, 30), "anyrun", "Sandbox verdict for the ZIP: malicious", _sandbox),
        ScenarioStep(
            _s(21), "entra-id", "Risky sign-in attempt with stolen credentials", _risky_sign_in
        ),
    ),
    edges=(
        _edge("user:jmeier", demo.LAPTOP, EdgeKind.LOGGED_ON_TO, "defender-endpoint"),
        _edge("user:jmeier", demo.MAIL_ID, EdgeKind.RECEIVED, "defender-office"),
        _edge("user:msteiner", demo.MAIL_ID_2, EdgeKind.RECEIVED, "defender-office"),
        _edge(demo.PROCESS_7ZIP, demo.LAPTOP, EdgeKind.RUNS_ON, "defender-endpoint"),
        _edge(demo.PROCESS_7ZIP, demo.FILE_ZIP, EdgeKind.EXECUTED, "defender-endpoint"),
        _edge(demo.PROCESS_STEALER, demo.LAPTOP, EdgeKind.RUNS_ON, "defender-endpoint"),
        _edge(demo.PROCESS_STEALER, demo.FILE_EXE, EdgeKind.EXECUTED, "defender-endpoint"),
        _edge(
            demo.PROCESS_STEALER,
            f"ip:{demo.C2_IP}",
            EdgeKind.COMMUNICATES_WITH,
            "defender-endpoint",
            "fortigate",
        ),
        _edge(
            f"domain:{demo.C2_DOMAIN}",
            f"ip:{demo.C2_IP}",
            EdgeKind.RESOLVES_TO,
            "anyrun",
            "threat-intel",
        ),
        _edge(demo.APP_7ZIP, demo.LAPTOP, EdgeKind.RUNS_ON, "tenable"),
        _edge(demo.LAPTOP, demo.CVE_7ZIP, EdgeKind.HAS_VULNERABILITY, "tenable"),
        _edge(demo.LAPTOP, demo.ZONE_OFFICE, EdgeKind.LOCATED_IN, "fortinac"),
        _edge(demo.FILE_SERVER, demo.ZONE_FINANCE, EdgeKind.LOCATED_IN, "fortinac"),
        _edge(demo.LAPTOP, demo.RULE_88, EdgeKind.ALLOWED_BY, "fortigate"),
        _edge(demo.SHARE_FINANCE, demo.FILE_SERVER, EdgeKind.RUNS_ON, "active-directory"),
        _edge(
            "group:gg-fs-zh01-finance-rw",
            demo.SHARE_FINANCE,
            EdgeKind.GRANTS_ACCESS_TO,
            "active-directory",
        ),
        _edge("user:jmeier", "group:gg-fs-zh01-finance-rw", EdgeKind.MEMBER_OF, "active-directory"),
        _edge("user:jmeier", "group:gg-zh-finance", EdgeKind.MEMBER_OF, "active-directory"),
        _edge("user:rhuber", demo.SHARE_FINANCE, EdgeKind.OWNS, "active-directory"),
    ),
)

SCENARIOS: dict[str, Scenario] = {SEC_INC_48213.id: SEC_INC_48213}

SEEDED_STARTS: dict[str, datetime] = {
    SEC_INC_48213.id: datetime(2026, 10, 27, 7, 31, tzinfo=UTC),
}
"""When each scenario happened in the demo seed (``vibesoar_db.seed.demo``): the phishing
mail arrived at 07:31 UTC, so Defender raised the alert at 07:39 (the seeded incident's
``discoveredAt``) and isolated the laptop at 07:39:45. The seed wins; a test in the worker
keeps the two aligned."""

SEEDED_ALERTS: dict[str, str] = {
    f"defender-endpoint:{DEFENDER_ALERT_ID}": SEC_INC_48213.ticket_id,
}
"""Alert key (``<provider>:<external id>``) -> the seeded ticket that already holds it.
Detection treats these as duplicates when the ticket exists, so replaying the seeded
world never opens a second incident (SEC-INC-50000) for SEC-INC-48213."""


def apply_scenario(suite: MockSuite, scenario: Scenario, start: datetime) -> list[StepRecord]:
    """Write every step of ``scenario`` into ``suite`` at once, as if it began at ``start``."""
    if start.tzinfo is None or start.utcoffset() is None:
        msg = "start must carry a time zone"
        raise ValueError(msg)
    records: list[StepRecord] = []
    for step in sorted(scenario.steps, key=lambda s: s.offset):
        at = start + step.offset
        step.apply(suite, at, start)
        records.append(
            StepRecord(
                offset_seconds=step.offset.total_seconds(),
                at=at,
                connector_id=step.connector_id,
                title=step.title,
            )
        )
    return records


def build_demo_suite(*, secrets: SecretsProvider | None = None, now: Clock = utcnow) -> MockSuite:
    """All twelve mocks holding the demo seed's world: the baseline plus every seeded
    scenario replayed at its seeded time (``SEEDED_STARTS``).

    The API and the worker each build one (the mocks are in memory per process); both get
    the same deterministic state for the seeded tickets, consistent with the seed's ids,
    names and times. Actions taken later change only the process that ran them.
    """
    suite = build_suite(secrets=secrets, now=now)
    for scenario_id, start in SEEDED_STARTS.items():
        apply_scenario(suite, SCENARIOS[scenario_id], start)
    return suite


class ScenarioEngine:
    """Replays a scenario. ``speed`` is a multiplier of real time; 0 replays instantly."""

    def __init__(
        self,
        suite: MockSuite,
        *,
        speed: float = 0.0,
        sleep: Sleep = asyncio.sleep,
        now: Clock = utcnow,
        on_step: StepHook | None = None,
    ) -> None:
        if speed < 0 or math.isnan(speed) or math.isinf(speed):
            msg = "speed must be 0 (instant) or a positive multiplier"
            raise ValueError(msg)
        self.suite = suite
        self.speed = speed
        self._sleep = sleep
        self._now = now
        self._on_step = on_step

    def default_start(self, scenario: Scenario) -> datetime:
        """The replay ends at the current time, so no event is dated in the future."""
        return self._now() - scenario.duration

    async def replay(
        self, scenario: Scenario, *, start: datetime | None = None
    ) -> list[StepRecord]:
        begin = start if start is not None else self.default_start(scenario)
        if begin.tzinfo is None or begin.utcoffset() is None:
            msg = "start must carry a time zone"
            raise ValueError(msg)
        records: list[StepRecord] = []
        previous = timedelta(0)
        for step in sorted(scenario.steps, key=lambda s: s.offset):
            gap = (step.offset - previous).total_seconds()
            if self.speed > 0 and gap > 0:
                await self._sleep(gap / self.speed)
            previous = step.offset
            at = begin + step.offset
            step.apply(self.suite, at, begin)
            record = StepRecord(
                offset_seconds=step.offset.total_seconds(),
                at=at,
                connector_id=step.connector_id,
                title=step.title,
            )
            records.append(record)
            if self._on_step is not None:
                self._on_step(record)
        return records

    async def run(self, scenario: Scenario, *, start: datetime | None = None) -> ScenarioResult:
        begin = start if start is not None else self.default_start(scenario)
        steps = await self.replay(scenario, start=begin)
        return await collect(scenario, self.suite, steps, begin, speed=self.speed)


async def collect(
    scenario: Scenario,
    suite: MockSuite,
    steps: list[StepRecord],
    start: datetime,
    *,
    speed: float = 0.0,
) -> ScenarioResult:
    """Read events and inventory back through SDK runners, one degraded connector at most."""
    registry = ConnectorRegistry()
    await suite.register(registry)
    outputs: list[ConnectorOutput] = []
    entities: dict[str, Entity] = {}
    degraded: list[str] = []
    for runner in registry.runners():
        await runner.health()
        try:
            events = await runner.fetch_events(start)
            inventory = await runner.fetch_inventory()
        except ConnectorError as error:
            degraded.append(runner.connector_id)
            outputs.append(ConnectorOutput(connector_id=runner.connector_id, error=str(error)))
            continue
        outputs.append(
            ConnectorOutput(
                connector_id=runner.connector_id, events=events, inventory_count=len(inventory)
            )
        )
        for item in inventory:
            _merge(
                entities, item.entity_id, item.display_name, item.attributes, runner.connector_id
            )
        for event in events:
            for entity_id in event.entity_ids:
                _merge(entities, entity_id, entity_id.split(":", 1)[1], {}, runner.connector_id)
    alert = next(
        (
            event
            for output in outputs
            if output.connector_id == "defender-endpoint"
            for event in output.events
            if event.kind == "alert"
        ),
        None,
    )
    edges = [e for e in scenario.edges if e.from_ in entities and e.to in entities]
    return ScenarioResult(
        scenario=scenario.id,
        ticket_id=scenario.ticket_id,
        title=scenario.title,
        speed=speed,
        started_at=start,
        finished_at=start + scenario.duration,
        steps=steps,
        alert=alert,
        outputs=outputs,
        connectors=registry.statuses(),
        entities=[entities[key] for key in sorted(entities)],
        edges=edges,
        degraded=degraded,
    )


def _merge(
    entities: dict[str, Entity], entity_id: str, name: str, attributes: Payload, source: str
) -> None:
    kind = entity_kind_of(entity_id)
    if kind not in {k.value for k in EntityKind}:
        return
    existing = entities.get(entity_id)
    if existing is None:
        entities[entity_id] = Entity(
            id=entity_id,
            kind=EntityKind(kind),
            display_name=name[:300],
            attributes=dict(attributes),
            sources=[source],
        )
        return
    merged = {**existing.attributes, **attributes}
    sources = existing.sources if source in existing.sources else [*existing.sources, source]
    display = existing.display_name
    if display == entity_id.split(":", 1)[1] and name != display:
        display = name[:300]
    entities[entity_id] = Entity(
        id=entity_id, kind=existing.kind, display_name=display, attributes=merged, sources=sources
    )


async def run_scenario(
    name: str,
    *,
    speed: float = 0.0,
    start: datetime | None = None,
    suite: MockSuite | None = None,
    sleep: Sleep = asyncio.sleep,
    on_step: StepHook | None = None,
) -> ScenarioResult:
    """Replay a named scenario into ``suite`` (a fresh one by default) and collect the result."""
    scenario = SCENARIOS.get(name)
    if scenario is None:
        msg = f"unknown scenario {name!r}; known: {', '.join(sorted(SCENARIOS))}"
        raise KeyError(msg)
    engine = ScenarioEngine(
        suite if suite is not None else build_suite(), speed=speed, sleep=sleep, on_step=on_step
    )
    return await engine.run(scenario, start=start)
