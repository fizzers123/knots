"""CF-021: the loader verifies a version in its own process before it decides with it."""

import asyncio
import json
import time
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import datetime

import pytest
from prometheus_client import REGISTRY
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime.core.content import ContentSource, GitContent, NoContent
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.state import CODE
from vibesoar_api.config_runtime.core.verify import canonical_text, sha256_hex
from vibesoar_contracts.config import (
    AUDIT_LOAD_REFUSED,
    AUDIT_LOADED,
    POLICY_VERSION_KEY,
    ConfigLoadRefusal,
    ConfigLoadStatus,
    ConfigProcessKind,
    ConfigVersionStatus,
)
from vibesoar_db.models import OutboxEvent
from vibesoar_policy.config.compiler import baseline_documents, compile_baseline

from .conftest import JUSTIFICATION, Repo, World, compiled_without_gp009, without_gp009

BASE = compile_baseline()


def make_loader(
    world: World,
    name: str = "a",
    *,
    content: ContentSource | None = None,
    sessions: Callable[[], AbstractAsyncContextManager[AsyncSession]] | None = None,
    grace: float = 60.0,
) -> ConfigLoader:
    return ConfigLoader(
        sessions=sessions if sessions is not None else world.sessions(),
        kind=ConfigProcessKind.API,
        settings=ConfigRuntimeSettings(config_promotion_record_grace_seconds=grace),
        content=content if content is not None else NoContent(),
        instance=f"api:test-{name}:1",
    )


def payload(event: OutboxEvent) -> dict[str, object]:
    assert isinstance(event.payload, dict)
    return event.payload


async def test_without_an_activation_the_code_decides(world: World) -> None:
    loader = make_loader(world)
    assert not loader.ready, "a loader that never read the database decides nothing"
    await loader.start()
    assert loader.snapshot() is CODE
    assert loader.snapshot().label == "code"
    assert world.loads() == []
    assert world.events() == []


async def test_the_baseline_is_verified_loaded_and_reported(world: World) -> None:
    v1 = world.baseline(BASE)
    loader = make_loader(world)
    await loader.start()
    snapshot = loader.snapshot()
    assert snapshot.available
    assert snapshot.label == "rbac:1"
    assert snapshot.loaded is not None
    assert snapshot.loaded.compiled.to_json() == BASE.to_json()

    (load,) = world.loads()
    assert (load.process_instance, load.process_kind, load.status, load.version_id) == (
        "api:test-a:1",
        ConfigProcessKind.API,
        ConfigLoadStatus.LOADED,
        v1.id,
    )
    runs = world.scalar(
        "SELECT count(*) FROM access_test_runs WHERE environment = 'PROD' AND "
        "status = 'passed' AND process_instance = 'api:test-a:1' AND guardrail_decisions > 0"
    )
    assert runs == 1
    (event,) = world.events(AUDIT_LOADED)
    body = payload(event)
    assert body[POLICY_VERSION_KEY] == "rbac:1"
    assert body["compiledSha256"] == BASE.sha256()
    assert "justification" not in body, "the baseline has no justification"
    assert "ticketId" not in body, "and names no work item"
    (record,) = world.audit(AUDIT_LOADED)
    assert record.resource == f"config_version:{v1.id}"

    seen = world.scalar("SELECT last_seen_at FROM config_loads")
    await asyncio.sleep(0.01)
    await loader.poll()
    later = world.scalar("SELECT last_seen_at FROM config_loads")
    assert isinstance(seen, datetime)
    assert isinstance(later, datetime)
    assert later > seen
    assert len(world.events(AUDIT_LOADED)) == 1, "a heartbeat is not a second load"


async def test_a_promotion_runs_the_version_suite_and_carries_the_justification(
    world: World, repo: Repo
) -> None:
    world.baseline(BASE)
    loader = make_loader(world, content=GitContent(repo.path))
    await loader.start()
    commit = repo.commit_rbac(baseline_documents())
    v2 = world.candidate(BASE, commit)
    world.promote(v2)
    await loader.poll()
    assert loader.snapshot().label == "rbac:2"
    runs = world.scalar(
        "SELECT cases_total FROM access_test_runs WHERE version_id = :v AND status = 'passed'",
        v=v2.id,
    )
    assert isinstance(runs, int)
    assert runs > 0, "the version's own access suite ran in this process"
    (event,) = [e for e in world.events(AUDIT_LOADED) if payload(e)["version"] == 2]
    body = payload(event)
    assert body["justification"] == JUSTIFICATION
    assert "ticketId" not in body, "no work item: no activity entry (BD-001)"
    assert body["fromPolicyVersion"] == "rbac:1"
    assert body[POLICY_VERSION_KEY] == "rbac:2"


async def test_a_tampered_compiled_value_is_refused_and_the_version_degraded(
    world: World, repo: Repo
) -> None:
    """The audit record of the promotion names the narrower value's hash; SQL as the owner
    then widens the stored value again, with a matching column hash. A process that starts
    now has nothing it may load, so it decides nothing (G16), and a refused version is not
    retried by the same process."""
    world.baseline(BASE)
    loader = make_loader(world, content=GitContent(repo.path))
    await loader.start()
    narrower = compiled_without_gp009()
    commit = repo.commit_rbac(without_gp009(), suites={})
    v2 = world.candidate(narrower, commit)
    world.promote(v2)
    world.tamper(v2, json.loads(BASE.to_json()), BASE.sha256())

    await loader.poll()
    assert loader.snapshot().label == "rbac:1", "the process keeps the version it had"
    assert world.status(v2) is ConfigVersionStatus.DEGRADED
    refused = [load for load in world.loads() if load.version_id == v2.id]
    assert [(r.status, r.refusal) for r in refused] == [
        (ConfigLoadStatus.REFUSED, ConfigLoadRefusal.HASH_MISMATCH)
    ]
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    body = payload(event)
    assert body["refusal"] == "hash_mismatch"
    assert body["degraded"] is True
    assert body[POLICY_VERSION_KEY] == "rbac:1"
    assert body["justification"] == JUSTIFICATION
    assert len(world.audit(AUDIT_LOAD_REFUSED)) == 1

    fresh = make_loader(world, "b", content=GitContent(repo.path))
    await fresh.start()
    assert not fresh.ready
    assert fresh.snapshot().loaded is None
    second = [payload(e) for e in world.events(AUDIT_LOAD_REFUSED)]
    assert [b["degraded"] for b in second] == [True, False], "degraded once"

    await loader.poll()
    assert len(world.events(AUDIT_LOAD_REFUSED)) == 2


async def test_a_column_hash_that_no_longer_matches_is_refused(world: World) -> None:
    world.baseline(BASE)
    v2 = world.candidate(BASE)
    world.promote(v2)
    changed = json.loads(BASE.to_json())
    changed["attributes"]["clearanceClaim"] = "other_claim"
    unchanged_hash = BASE.sha256()
    world.tamper(v2, changed, unchanged_hash)
    loader = make_loader(world)
    await loader.start()
    assert not loader.ready
    (refused,) = world.loads()
    assert refused.refusal is ConfigLoadRefusal.HASH_MISMATCH


async def test_the_loader_waits_for_the_promotion_record_then_refuses_without_it(
    world: World,
) -> None:
    world.baseline(BASE)
    loader = make_loader(world)
    await loader.start()
    v2 = world.candidate(BASE)
    world.promote(v2, record=False)
    await loader.poll()
    assert loader.snapshot().label == "rbac:1", "the audit writer has a moment to chain it"
    assert world.events(AUDIT_LOAD_REFUSED) == []

    impatient = make_loader(world, "b", grace=0)
    await impatient.start()
    assert not impatient.ready
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    assert payload(event)["check"] == "no_promotion_record"


async def test_a_value_that_breaks_a_guardrail_is_refused_even_with_matching_hashes(
    world: World,
) -> None:
    world.baseline(BASE)
    v2 = world.candidate(BASE)
    wider = json.loads(BASE.to_json())
    breaks_guardrail_g6 = "global"
    wider["policy"]["rules"]["platform_admin"]["ticket.read"] = breaks_guardrail_g6
    digest = sha256_hex(canonical_text(wider))
    world.tamper(v2, wider, digest)
    world.promote(v2, record_sha256=digest)
    loader = make_loader(world)
    await loader.start()
    assert not loader.ready
    (refused,) = [load for load in world.loads() if load.version_id == v2.id]
    assert refused.refusal is ConfigLoadRefusal.GUARDRAILS_FAILED
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    guardrail_failures = payload(event)["guardrailFailures"]
    assert isinstance(guardrail_failures, int)
    assert guardrail_failures >= 1


async def test_a_failing_access_suite_is_refused_with_its_case_ids(
    world: World, repo: Repo
) -> None:
    world.baseline(BASE)
    commit_whose_suite_still_expects_gp009 = repo.commit_rbac(without_gp009())
    v2 = world.candidate(compiled_without_gp009(), commit_whose_suite_still_expects_gp009)
    world.promote(v2)
    loader = make_loader(world, content=GitContent(repo.path))
    await loader.start()
    assert not loader.ready
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    body = payload(event)
    assert body["refusal"] == "access_suite_failed"
    failed = body["failedCaseIds"]
    assert isinstance(failed, list)
    assert "l1-reads-any-fw-request" in failed
    assert (
        world.scalar(
            "SELECT count(*) FROM access_test_runs WHERE version_id = :v AND status = 'failed'",
            v=v2.id,
        )
        == 1
    )


async def test_a_version_whose_suite_cannot_be_read_is_refused(world: World) -> None:
    world.baseline(BASE)
    v2 = world.candidate(BASE)
    world.promote(v2)
    loader = make_loader(world, content=NoContent())
    await loader.start()
    assert not loader.ready
    (refused,) = [load for load in world.loads() if load.version_id == v2.id]
    assert refused.refusal is ConfigLoadRefusal.UNREADABLE


@pytest.mark.serial
async def test_two_processes_switch_within_ten_seconds_of_a_promotion(
    world: World, repo: Repo
) -> None:
    """With the default poll interval (5 s): both processes run the new version within
    10 s of the promotion, and each reports it in ``config_loads``."""
    world.baseline(BASE)
    content = GitContent(repo.path)
    first = make_loader(world, "a", content=content)
    second = make_loader(world, "b", content=content)
    assert first.settings.config_poll_seconds == 5
    for loader in (first, second):
        await loader.start()
        assert loader.snapshot().label == "rbac:1"
    stop = asyncio.Event()
    tasks = [asyncio.create_task(loader.run(stop)) for loader in (first, second)]
    try:
        v2 = world.candidate(compiled_without_gp009(), repo.commit_rbac(without_gp009(), {}))
        promoted = time.monotonic()
        world.promote(v2)
        for _ in range(400):
            labels = {first.snapshot().label, second.snapshot().label}
            if labels == {"rbac:2"} or time.monotonic() - promoted >= 10:
                break
            await asyncio.sleep(0.05)
        elapsed = time.monotonic() - promoted
    finally:
        stop.set()
        await asyncio.gather(*tasks)
    assert first.snapshot().label == second.snapshot().label == "rbac:2"
    assert elapsed < 10
    loaded = {load.process_instance for load in world.loads() if load.version_id == v2.id}
    assert loaded == {"api:test-a:1", "api:test-b:1"}


async def test_the_integrity_sweep_degrades_once_when_git_differs(world: World, repo: Repo) -> None:
    """The commit says "without GP-009", the stored and recorded value is the baseline."""
    world.baseline(BASE)
    commit = repo.commit_rbac(without_gp009(), suites={})
    v2 = world.candidate(BASE, commit)
    world.promote(v2)
    content = GitContent(repo.path)
    first = make_loader(world, "a", content=content)
    second = make_loader(world, "b", content=content)
    for loader in (first, second):
        await loader.start()
        assert loader.snapshot().label == "rbac:2"
        await loader.integrity_sweep()
    assert world.status(v2) is ConfigVersionStatus.DEGRADED
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    body = payload(event)
    assert (body["check"], body["finding"]) == ("integrity_sweep", "git_differs")
    assert first.snapshot().label == "rbac:2", "a sweep finding degrades, it does not unload"


async def test_the_integrity_sweep_sees_a_stored_value_changed_after_the_load(
    world: World,
) -> None:
    v1 = world.baseline(BASE)
    loader = make_loader(world)
    await loader.start()
    await loader.integrity_sweep()
    assert world.status(v1) is ConfigVersionStatus.IN_PROD, "no finding, no change"
    changed = json.loads(BASE.to_json())
    changed["attributes"]["clearanceClaim"] = "other_claim"
    world.tamper(v1, changed, sha256_hex(canonical_text(changed)))
    await loader.integrity_sweep()
    assert world.status(v1) is ConfigVersionStatus.DEGRADED
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    assert payload(event)["finding"] == "stored_value_changed"


async def test_the_version_metric_names_the_loaded_version(world: World) -> None:
    world.baseline(BASE)
    loader = make_loader(world, "metric")
    await loader.start()
    value = REGISTRY.get_sample_value(
        "knots_config_version_info", {"domain": "rbac", "version": "1"}
    )
    assert value is not None
    assert value >= 1


async def test_a_database_outage_keeps_the_loaded_version(world: World) -> None:
    world.baseline(BASE)
    healthy = world.sessions()
    calls = {"down": False}

    def sessions() -> AbstractAsyncContextManager[AsyncSession]:
        if calls["down"]:
            raise ConnectionError("database down")
        return healthy()

    loader = make_loader(world, sessions=sessions)
    await loader.start()
    calls["down"] = True
    await loader.tick()
    assert loader.snapshot().label == "rbac:1"
