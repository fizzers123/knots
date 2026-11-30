"""CF-T7 (security review): an activation is bound to its own audit record, and only the
shipped baseline is a baseline.

Someone with SQL as ``app_rw`` can set a retired version back to ``in_prod`` and add a
``config_activations`` row, or insert a version of ``origin: baseline`` in PROD (the
triggers allow both: break-glass and the first start do the same). Neither writes the
audit record of that activation, so the loader refuses the version and degrades it.
"""

from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from vibesoar_api.config_runtime.core import loader as loader_module
from vibesoar_api.config_runtime.core.content import GitContent, NoContent
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_contracts.config import (
    AUDIT_LOAD_REFUSED,
    AUDIT_PROMOTED_TO_PROD,
    ConfigActivationKind,
    ConfigDomainId,
    ConfigProcessKind,
    ConfigVersionStatus,
)
from vibesoar_db.models import ConfigActivation, ConfigVersion, OutboxEvent
from vibesoar_policy.config.compiler import baseline_documents, compile_baseline

from .conftest import Repo, World, compiled_without_gp009

BASE = compile_baseline()


def make_loader(
    world: World, name: str, *, grace: float = 0.0, repo: Repo | None = None
) -> ConfigLoader:
    return ConfigLoader(
        sessions=world.sessions(),
        kind=ConfigProcessKind.API,
        settings=ConfigRuntimeSettings(config_promotion_record_grace_seconds=grace),
        content=NoContent() if repo is None else GitContent(repo.path),
        instance=f"api:records-{name}:1",
    )


def payload(event: OutboxEvent) -> dict[str, object]:
    assert isinstance(event.payload, dict)
    return event.payload


def _reactivate_by_sql(world: World, back: ConfigVersion, current: ConfigVersion) -> None:
    """As ``app_rw`` would: retire PROD, set an earlier version back to ``in_prod`` and
    add an activation row, with no audit record of that activation."""
    with Session(world.owner) as s:
        s.execute(text("SET LOCAL ROLE app_rw"))
        s.execute(
            text("UPDATE config_versions SET status = 'retired' WHERE id = :id"),
            {"id": current.id},
        )
        s.execute(
            text("UPDATE config_versions SET status = 'in_prod' WHERE id = :id"), {"id": back.id}
        )
        s.add(
            ConfigActivation(
                id=uuid4(),
                domain=ConfigDomainId.RBAC,
                version_id=back.id,
                from_version_id=current.id,
                kind=ConfigActivationKind.PROMOTE,
                activated_by="admin2",
            )
        )
        s.commit()


async def test_an_activation_without_its_own_record_is_refused(world: World, repo: Repo) -> None:
    """v2's genuine promotion record vouches for v2's first activation only, never for
    an activation added later by SQL (bypassing the rollback rules)."""
    world.baseline(BASE)
    v2 = world.candidate(BASE, repo.commit_rbac(baseline_documents()))
    world.promote(v2)
    first = make_loader(world, "a", grace=60, repo=repo)
    await first.start()
    assert first.snapshot().label == "rbac:2"
    v3 = world.candidate(BASE, repo.commit_rbac(baseline_documents()))
    world.promote(v3)
    await first.poll()
    assert first.snapshot().label == "rbac:3"

    _reactivate_by_sql(world, v2, v3)
    late = make_loader(world, "b", repo=repo)
    await late.start()
    assert not late.ready, "no version this process may load"
    assert world.status(v2) is ConfigVersionStatus.DEGRADED
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    assert (payload(event)["version"], payload(event)["check"]) == (2, "no_promotion_record")
    await first.poll()
    assert first.snapshot().label == "rbac:3", "a running process keeps its version"


async def test_a_record_of_another_activation_never_vouches(world: World) -> None:
    """A record that names another activation, or another version, does not count."""
    v1 = world.baseline(BASE)
    v2 = world.candidate(BASE)
    world.promote(v2, record=False)
    baseline_activation = world.latest_activation(v1)
    world.record(v2, BASE.sha256(), AUDIT_PROMOTED_TO_PROD, activation=baseline_activation)
    loader = make_loader(world, "a")
    await loader.start()
    assert not loader.ready
    assert world.status(v2) is ConfigVersionStatus.DEGRADED


async def test_an_activation_waits_while_its_record_is_in_the_outbox(
    world: World, repo: Repo
) -> None:
    """Past the grace period, but the activation's event is not chained yet: the process
    waits, refuses nothing and degrades nothing, and loads once it is chained."""
    world.baseline(BASE)
    loader = make_loader(world, "a", repo=repo)
    await loader.start()
    v2 = world.candidate(BASE, repo.commit_rbac(baseline_documents()))
    world.promote(v2, record=False)
    world.record(v2, BASE.sha256(), AUDIT_PROMOTED_TO_PROD, chain=False)
    await loader.poll()
    assert loader.snapshot().label == "rbac:1"
    assert world.events(AUDIT_LOAD_REFUSED) == []
    assert world.status(v2) is ConfigVersionStatus.IN_PROD
    world.chain()
    await loader.poll()
    assert loader.snapshot().label == "rbac:2"


async def test_a_baseline_row_that_is_not_the_shipped_baseline_is_refused(world: World) -> None:
    """``origin: baseline`` skips the access suite and the recompile from git: a forged
    baseline row with its own record is still refused."""
    forged = world.baseline(compiled_without_gp009())
    loader = make_loader(world, "a")
    await loader.start()
    assert not loader.ready
    assert world.status(forged) is ConfigVersionStatus.DEGRADED
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    assert payload(event)["check"] == "not_the_shipped_baseline"


async def test_the_integrity_sweep_refuses_a_baseline_that_is_not_shipped(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that loaded a baseline that this release no longer ships degrades it."""
    v1 = world.baseline(BASE)
    loader = make_loader(world, "a")
    await loader.start()
    assert loader.snapshot().label == "rbac:1"
    monkeypatch.setattr(loader_module, "_shipped_baseline", lambda: "0" * 64)
    await loader.integrity_sweep()
    assert world.status(v1) is ConfigVersionStatus.DEGRADED
    (event,) = world.events(AUDIT_LOAD_REFUSED)
    assert (payload(event)["check"], payload(event)["finding"]) == (
        "integrity_sweep",
        "not_the_shipped_baseline",
    )
