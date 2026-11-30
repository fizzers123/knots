"""CN-024: connector canaries. After every switch of a connector version (promotion,
rollback, the baseline activation) one round runs: a dry-run canary per action on a canary
entity, generated from the kinds, through the version's own compiled value, and, after a
promotion or rollback, the canaries of the flows its source serves. Canaries only ever run
dry: the mock world's PROD digest is the same before and after every round. A failing
canary marks the version degraded, never the flow.

PROD is an in-process mock world (its PROD tenant with the demo suite, as the stack's),
reached over ASGI with the connectors' own tokens; every request is recorded.
"""

import dataclasses
import json
import uuid
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import pytest
from sqlalchemy import func, select, text

from vibesoar_connector_sdk import ConnectorEvent, PermanentConnectorError, RateLimitedError
from vibesoar_connector_sdk.broker import BrokerRefusedError, EgressPolicy
from vibesoar_connector_sdk.broker.refusals import BrokerRefusal
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF, PROD_TENANT, PROFILES, token_ref
from vibesoar_connectors_mock.scenario import build_demo_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_DEGRADED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import CanaryRunStatus, CanaryStepName, CanaryTrigger
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.digest import world_digest
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World as MockWorld
from vibesoar_mockworld.world import Worlds
from vibesoar_policy.testing import canary_lookalike
from vibesoar_worker.canary import connectors as canaries
from vibesoar_worker.canary import store
from vibesoar_worker.canary.connectors import (
    AUDIT_CONNECTOR_CANARIES,
    ConnectorCanaries,
    Outcome,
    canary_kinds,
    classify,
)
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.connectors.replay import MemorySecrets
from vibesoar_worker.connectors.scripts import ScriptRefusedError
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.normalisers import Outcome as NormaliseOutcome
from vibesoar_worker.signals.normalisers import Status
from vibesoar_worker.signals.normalisers.defender_xdr import DefenderXdrNormaliser

from .conftest import Sessions, World, add_flow_version, version_row
from .test_canary import drive

ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"
BASELINE: Final = sorted(p.name for p in CONNECTORS.iterdir() if (p / "connector.yaml").is_file())
WORLD_URL: Final = "http://mock-world"
NO_CANARY: Final = frozenset({"firewall.update_policy", "sandbox.submit_file"})
"""The baseline's actions without a canary entity: a rule of the demo firewall, a file hash."""
NO_CANARY_KINDS: Final = NO_CANARY | {"cti.publish_objects"}
"""Every kind without a canary entity: the baseline's, and a TAXII collection
(``cti.publish_objects``, AN-030: no example params and no canary collection; its dry run
is a preview of the exact JSON). No baseline definition implements it yet (AN-032 adds
``taxii-cti``)."""
JUSTIFICATION: Final = "Map the alert ids of the Graph security API (CN-024 canary test)."
RESET: Final = (
    "DELETE FROM connector_scenario_runs",
    "DELETE FROM connector_versions",
)
"""What these tests write (no activation: ``connector_activations`` is append-only)."""


@dataclasses.dataclass
class Prod:
    world: MockWorld
    secrets: MemorySecrets
    transport: "Recording"


class Recording(httpx.AsyncBaseTransport):
    """The mock world over ASGI; every request's method, path and dry-run flag recorded."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.requests: list[tuple[str, str, object]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        dry: object = None
        if body:
            loaded = json.loads(body)
            dry = loaded.get("dryRun") if isinstance(loaded, dict) else None
        self.requests.append((request.method, request.url.path, dry))
        return await self.inner.handle_async_request(request)


@pytest.fixture
def prod() -> Prod:
    ids = [p.connector_id for p in PROFILES]
    secrets = MemorySecrets({token_ref(c): f"canary-test-{uuid.uuid4().hex}" for c in ids})
    world = MockWorld(
        PROD_TENANT,
        build_demo_suite(),
        build_sources(generate=False, scheduled_outages=False),
        "demo",
        "off",
    )
    app = create_app(
        MockWorldSettings(),
        secrets_provider=secrets,
        admin_secrets=MemorySecrets({ADMIN_TOKEN_REF: uuid.uuid4().hex}),
        worlds=Worlds(world),
        load_planters=False,
    )
    return Prod(world, secrets, Recording(httpx.ASGITransport(app=app)))


@pytest.fixture
async def clean(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        for statement in RESET:
            await session.execute(text(statement))


def rounds_of(sessions: Sessions, prod: Prod, world: World | None = None) -> ConnectorCanaries:
    return ConnectorCanaries(
        sessions,
        secrets=prod.secrets,
        base_url=WORLD_URL,
        transport=prod.transport,
        egress=EgressPolicy(["mock-world"]),
        policy=HttpPolicy(max_retries=0),
        flows=world.service.start_source_flows if world is not None else canaries.no_flows,
    )


def _compiled(connector_id: str) -> tuple[dict[str, object], str, str]:
    folder = read_directory(CONNECTORS / connector_id)
    compilation = folder.compile()
    return json.loads(compilation.canonical_json), compilation.sha256, folder.content_sha256


async def add_baseline(owner: Sessions, connector_id: str) -> db.ConnectorVersion:
    """Version 1 as CN-020's baseline activation writes it, and its switch event."""
    compiled, digest, content = _compiled(connector_id)
    now = datetime.now(UTC)
    row = db.ConnectorVersion(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version=1,
        origin=ConnectorVersionOrigin.BASELINE,
        content_sha256=content,
        compiled=compiled,
        compiled_sha256=digest,
        script_hashes=[],
        schema_version=1,
        reads_changed=False,
        actions_changed=False,
        owner_approval_required=False,
        status=ConnectorVersionStatus.IN_PROD,
        author_id="knots",
        contributor_ids=[],
        committed_at=now,
        synced_at=now,
    )
    async with owner() as session, session.begin():
        session.add(row)
        session.add(switch_event(AUDIT_BASELINE_ACTIVATED, connector_id, 1))
    return row


def switch_event(event_type: str, connector_id: str, version: int) -> db.OutboxEvent:
    key = "toVersion" if event_type == AUDIT_ROLLED_BACK else "version"
    return db.OutboxEvent(
        event_type=event_type,
        aggregate_type="connector_version",
        aggregate_id=f"{connector_id}:{version}",
        actor_id=None if event_type == AUDIT_BASELINE_ACTIVATED else "admin2",
        payload={"connectorId": connector_id, key: version, "activationId": str(uuid.uuid4())},
    )


async def promote_commit_version(
    owner: Sessions, connector_id: str, *, proven: bool
) -> db.ConnectorVersion:
    """Version 2 from a commit, through TEST into PROD (the baseline retired), as CN-020's
    life cycle leaves it; with or without a passed purity proof of its compiled value."""
    compiled, digest, content = _compiled(connector_id)
    now = datetime.now(UTC)
    row = db.ConnectorVersion(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version=2,
        origin=ConnectorVersionOrigin.COMMIT,
        commit_sha="c" * 40,
        content_sha256=content,
        compiled=compiled,
        compiled_sha256=digest,
        script_hashes=[],
        schema_version=1,
        reads_changed=False,
        actions_changed=True,
        owner_approval_required=True,
        status=ConnectorVersionStatus.VALIDATED,
        author_id="admin1",
        contributor_ids=["admin1"],
        committed_at=now,
        synced_at=now,
    )
    async with owner() as session, session.begin():
        session.add(row)
        await session.flush()
        row.status = ConnectorVersionStatus.IN_TEST
        row.deployed_by, row.deployed_at, row.justification = "admin1", now, JUSTIFICATION
        await session.flush()
        if proven:
            session.add(
                db.ConnectorScenarioRun(
                    version_id=row.id,
                    commit_sha="c" * 40,
                    check=ConnectorScenarioCheck.READ_PURITY,
                    request_names=["query", "action"],
                    action_ids=[],
                    status=ConnectorRunStatus.PASSED,
                    failures=[],
                    requested_by="admin1",
                    started_at=now,
                    finished_at=now,
                )
            )
        baseline = await session.scalar(
            select(db.ConnectorVersion).where(
                db.ConnectorVersion.connector_id == connector_id,
                db.ConnectorVersion.version == 1,
            )
        )
        assert baseline is not None
        baseline.status = ConnectorVersionStatus.RETIRED
        await session.flush()
        row.status = ConnectorVersionStatus.IN_PROD
        row.promoted_by, row.promoted_at = "admin2", now
        session.add(switch_event(AUDIT_PROMOTED_TO_PROD, connector_id, 2))
    return row


async def events(owner: Sessions, event_type: str) -> list[db.OutboxEvent]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.event_type == event_type)
                .order_by(db.OutboxEvent.id)
            )
        )


async def status_of(owner: Sessions, connector_id: str, version: int) -> ConnectorVersionStatus:
    async with owner() as session:
        found = await session.scalar(
            select(db.ConnectorVersion.status).where(
                db.ConnectorVersion.connector_id == connector_id,
                db.ConnectorVersion.version == version,
            )
        )
        assert found is not None
        return found


def test_every_kind_gets_canary_params_on_canary_entities_only() -> None:
    kinds = canary_kinds()
    assert {a for a, p in kinds.items() if p is None} == NO_CANARY_KINDS
    for action_id, params in kinds.items():
        if params is None:
            continue
        targets = params.targets()
        assert targets, action_id
        assert all(canary_lookalike(t) for t in targets), action_id
        raw = params.model_dump_json(by_alias=True)
        for demo_value in ("jmeier", "laptop-zh", "203.0.113.47", "SEC-INC-48213"):
            assert demo_value not in raw, (action_id, demo_value)


@pytest.mark.parametrize(
    ("error", "outcome", "code"),
    [
        (PermanentConnectorError("mock-world: HTTP 404 (refused)"), Outcome.ENTITY_UNKNOWN, None),
        (PermanentConnectorError("mock-world: HTTP 403 (refused)"), Outcome.ENTITY_REFUSED, None),
        (PermanentConnectorError("mock-world: HTTP 404"), Outcome.FAILED, "product_refused"),
        (PermanentConnectorError("mock-world: HTTP 403 (forbidden)"), Outcome.FAILED, None),
        (PermanentConnectorError("mock-world: HTTP 401"), Outcome.FAILED, None),
        (PermanentConnectorError("mock-world: HTTP 422 (refused)"), Outcome.FAILED, None),
        (RateLimitedError("mock-world: HTTP 429"), Outcome.FAILED, "rate_limited"),
        (
            BrokerRefusedError("x", "action", BrokerRefusal.READ_NOT_PROVEN),
            Outcome.FAILED,
            "read_not_proven",
        ),
        pytest.param(
            ScriptRefusedError("defender-endpoint", "endpoint.isolate", "not_found"),
            Outcome.ENTITY_UNKNOWN,
            None,
            id="CN-031 a script's lookup found no such machine, the product's own not-found",
        ),
        (
            ScriptRefusedError("defender-endpoint", "endpoint.isolate", "device_not_unique"),
            Outcome.FAILED,
            None,
        ),
        (
            ScriptRefusedError("defender-endpoint", "endpoint.isolate", "not_found_here"),
            Outcome.FAILED,
            None,
        ),
    ],
)
def test_only_the_products_own_answer_about_the_canary_entity_passes(
    error: Exception, outcome: Outcome, code: str | None
) -> None:
    found, found_code = classify(error)
    assert found is outcome
    if code is not None:
        assert found_code == code


async def test_the_baseline_round_dry_runs_every_action_and_prod_is_unchanged(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod
) -> None:
    """Every action of the definitions is in the round, AN-034's cti.publish_objects too,
    which has no canary collection. Canaries only ever run dry: every action request carried
    dryRun, and the world is as it was. One audit record per round, ids and codes only;
    nothing degraded, no flow canary after a baseline activation. Each switch gets its round
    once."""
    for connector_id in BASELINE:
        await add_baseline(owner, connector_id)
    before = await world_digest(prod.world)
    rounds = await rounds_of(sessions, prod).run_due()

    assert sorted(r.switch.connector_id for r in rounds) == BASELINE
    failing = [r.switch.connector_id for r in rounds if r.status is not ConnectorRunStatus.PASSED]
    assert failing == []
    actions = [a for r in rounds for a in r.actions]
    assert len(actions) == 24
    ran = [a for a in actions if a.outcome is not Outcome.NO_CANARY_ENTITY]
    assert len(ran) == 21
    no_entity = {a.action_id for a in actions if a.outcome is Outcome.NO_CANARY_ENTITY}
    assert no_entity == NO_CANARY_KINDS
    posts = [(p, d) for m, p, d in prod.transport.requests if m == "POST" and "/actions/" in p]
    assert len(posts) == 21
    assert all(d is True for _, d in posts)
    assert await world_digest(prod.world) == before
    recorded = await events(owner, AUDIT_CONNECTOR_CANARIES)
    assert len(recorded) == len(BASELINE)
    assert all(e.payload["dryRunOnly"] is True for e in recorded)
    assert all(e.payload["flowRunIds"] == [] for e in recorded)
    text_of = json.dumps([e.payload for e in recorded])
    for value in ("canary-ws", "198.51.100.250", "KNOTS canary"):
        assert value not in text_of
    assert await events(owner, AUDIT_DEGRADED) == []
    for connector_id in BASELINE:
        assert await status_of(owner, connector_id, 1) is ConnectorVersionStatus.IN_PROD
    assert await rounds_of(sessions, prod).run_due() == []


async def test_a_promoted_version_without_its_purity_proof_fails_and_is_degraded(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod
) -> None:
    await add_baseline(owner, "fortinac")
    await rounds_of(sessions, prod).run_due()
    await promote_commit_version(owner, "fortinac", proven=False)
    before = await world_digest(prod.world)
    sent_before_the_round = len(prod.transport.requests)

    [found] = await rounds_of(sessions, prod).run_due()

    assert found.status is ConnectorRunStatus.FAILED
    assert {(a.action_id, a.code) for a in found.actions} == {
        ("nac.quarantine", "read_not_proven"),
        ("nac.release", "read_not_proven"),
    }
    assert len(prod.transport.requests) == sent_before_the_round
    assert await world_digest(prod.world) == before
    assert await status_of(owner, "fortinac", 2) is ConnectorVersionStatus.DEGRADED
    [degraded] = await events(owner, AUDIT_DEGRADED)
    assert degraded.payload["source"] == "canary"
    assert degraded.payload["failedActions"] == ["nac.quarantine", "nac.release"]
    assert degraded.payload["justification"] == JUSTIFICATION
    assert degraded.actor_id is None


async def test_a_promoted_version_with_its_proof_passes(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod
) -> None:
    await add_baseline(owner, "fortinac")
    await rounds_of(sessions, prod).run_due()
    await promote_commit_version(owner, "fortinac", proven=True)
    [found] = await rounds_of(sessions, prod).run_due()
    assert found.status is ConnectorRunStatus.PASSED
    assert {a.outcome for a in found.actions} == {Outcome.ENTITY_UNKNOWN}
    assert await status_of(owner, "fortinac", 2) is ConnectorVersionStatus.IN_PROD


async def test_a_round_without_an_instance_is_an_error_and_degrades_nothing(
    owner: Sessions, sessions: Sessions, clean: None
) -> None:
    await add_baseline(owner, "defender-endpoint")
    [found] = await ConnectorCanaries(sessions, secrets=None).run_due()
    assert (found.status, found.error) == (ConnectorRunStatus.ERROR, "no_instance")
    assert await status_of(owner, "defender-endpoint", 1) is ConnectorVersionStatus.IN_PROD
    [recorded] = await events(owner, AUDIT_CONNECTOR_CANARIES)
    assert recorded.payload["status"] == "error"


async def test_a_switch_prod_no_longer_runs_gets_no_round(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod
) -> None:
    await add_baseline(owner, "tenable")
    async with owner() as session, session.begin():
        session.add(switch_event(AUDIT_ROLLED_BACK, "tenable", 7))
    rounds = await rounds_of(sessions, prod).run_due()
    assert [(r.switch.version, r.switch.kind.value) for r in rounds] == [(1, "baseline")]


class DropsTheEvidence:
    """Defender XDR's flow as a connector change that lost the evidence would feed it."""

    source_id = "defender-xdr"

    def __init__(self) -> None:
        self.builtin = DefenderXdrNormaliser()

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[NormaliseOutcome]:
        return [
            dataclasses.replace(o, record={**o.record, "entityRefs": []})
            if o.status is Status.EMITTED and o.record is not None
            else o
            for o in self.builtin.normalise(batch)
        ]


@pytest.fixture
def broken_feed() -> Iterator[None]:
    normalisers.register(DropsTheEvidence())
    yield
    normalisers.reset()


async def _baseline_round_without_a_flow_canary(service: CanaryService) -> None:
    await service.on_connector_switches()


async def _flow_round(
    owner: Sessions, sessions: Sessions, prod: Prod, world: World
) -> canaries.Round:
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    await add_baseline(owner, "defender-xdr")
    service = world.service
    service.connectors = rounds_of(sessions, prod, world)
    await _baseline_round_without_a_flow_canary(service)
    await promote_commit_version(owner, "defender-xdr", proven=True)
    [found] = await service.on_connector_switches()
    return found


async def test_a_promotion_runs_the_canaries_of_the_flows_its_source_serves(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod, world: World
) -> None:
    """Defender XDR is a source: the round has no action. It judged the connector: the
    flow's own promotion canary is still due."""
    async with owner() as session, session.begin():
        session.add(
            db.OutboxEvent(
                event_type=store.PROMOTED,
                aggregate_type="flow_version",
                aggregate_id="defender-xdr:1",
                actor_id="admin2",
                payload={"flowId": "defender-xdr", "version": 1},
            )
        )
    found = await _flow_round(owner, sessions, prod, world)
    assert found.actions == []
    [run_id] = found.flow_run_ids
    [run] = await drive(world, [run_id])
    assert (run.flow_id, run.trigger) == ("defender-xdr", CanaryTrigger.PROMOTION)
    assert run.status is CanaryRunStatus.PASSED
    assert await status_of(owner, "defender-xdr", 2) is ConnectorVersionStatus.IN_PROD
    assert len(await world.service.on_prod_changes()) == 1


async def rounds_of_version(owner: Sessions, version: int) -> list[db.OutboxEvent]:
    return [
        e
        for e in await events(owner, AUDIT_CONNECTOR_CANARIES)
        if e.payload.get("version") == version
    ]


async def test_a_promotion_round_waits_for_a_running_scheduled_canary_and_then_runs_it(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod, world: World
) -> None:
    """NB-026: the 15-minute schedule's canary of the source's flow is running when the
    switch comes. The round must not leave the flow out (it would judge the new version
    with no flow canary at all): it waits, starting nothing and recording no round, and runs
    on the watch after that canary ends. One round per switch."""
    await add_flow_version(owner, "defender-xdr", 1, status=FlowVersionStatus.IN_PROD)
    await add_baseline(owner, "defender-xdr")
    service = world.service
    service.connectors = rounds_of(sessions, prod, world)
    await _baseline_round_without_a_flow_canary(service)
    [scheduled] = await service.schedule()
    await promote_commit_version(owner, "defender-xdr", proven=True)

    assert await service.on_connector_switches() == []
    assert await rounds_of_version(owner, 2) == []
    async with owner() as session:
        runs = await session.scalar(select(func.count()).select_from(db.CanaryRun))
    only_the_scheduled_one = 1
    assert runs == only_the_scheduled_one

    [done] = await drive(world, [scheduled])
    assert done.trigger is CanaryTrigger.SCHEDULE
    [found] = await service.on_connector_switches()
    [run_id] = found.flow_run_ids
    [run] = await drive(world, [run_id])
    assert (run.flow_id, run.trigger) == ("defender-xdr", CanaryTrigger.PROMOTION)
    assert run.status is CanaryRunStatus.PASSED
    [emitted] = await rounds_of_version(owner, 2)
    assert emitted.payload["flowRunIds"] == [run_id]
    assert await service.on_connector_switches() == []


async def test_a_failing_flow_canary_degrades_the_connector_version_not_the_flow(
    owner: Sessions,
    sessions: Sessions,
    clean: None,
    prod: Prod,
    world: World,
    broken_feed: None,
) -> None:
    found = await _flow_round(owner, sessions, prod, world)
    [run] = await drive(world, found.flow_run_ids)
    assert run.status is CanaryRunStatus.FAILED
    step = next(s for s in run.steps if s.name is CanaryStepName.SIGNAL_STORED)
    assert step.message == "signal not testing (fields: entityRefs)"
    assert await status_of(owner, "defender-xdr", 2) is ConnectorVersionStatus.DEGRADED
    assert (await version_row(owner, "defender-xdr", 1)).status is FlowVersionStatus.IN_PROD
    [degraded] = await events(owner, AUDIT_DEGRADED)
    assert degraded.payload["canaryRunId"] == run.id
    assert degraded.payload["source"] == "canary"


async def test_rounds_wait_while_canaries_are_off(
    owner: Sessions, sessions: Sessions, clean: None, prod: Prod, world: World
) -> None:
    """Switched on again later (the demo reset's finish step), the round still runs."""
    from vibesoar_worker.canary.runner import CanarySettings
    from vibesoar_worker.canary.service import CanaryService

    await add_baseline(owner, "citrix")
    off = CanaryService(
        sessions,
        world.runner,
        settings=CanarySettings(enabled=False),
        connectors=rounds_of(sessions, prod),
    )
    assert await off.on_connector_switches() == []
    assert prod.transport.requests == []
    on = CanaryService(sessions, world.runner, connectors=rounds_of(sessions, prod))
    [found] = await on.on_connector_switches()
    assert found.switch.occurred_at > datetime.now(UTC) - timedelta(hours=1)
