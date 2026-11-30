"""FT-040: the RBAC loader also loads every other domain, verified the same way.

- before the ``sla`` domain is activated nothing changes: the snapshot is RBAC's own;
- an activated ``sla`` version is loaded, reported (``config_loads`` with its domain) and
  bound for a request next to RBAC (``active_sla()``);
- a version whose stored value was changed is refused and degraded, and with nothing of
  that domain loaded the snapshot is unavailable (G16).
"""

import json
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.state import CODE
from vibesoar_audit.writer import append_all
from vibesoar_contracts.config import (
    AUDIT_BASELINE_ACTIVATED,
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
)
from vibesoar_db.models import ConfigActivation, ConfigLoad, ConfigVersion, OutboxEvent
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.config.sla.active import active_sla
from vibesoar_policy.config.sla.compiler import compile_baseline as compile_sla_baseline

from .conftest import World
from .test_loader import make_loader

SLA = compile_sla_baseline()


def sla_baseline(world: World, *, compiled_sha256: str | None = None) -> ConfigVersion:
    """``sla`` version 1, the shipped baseline, activated by KNOTS and chained."""
    with Session(world.owner, expire_on_commit=False) as s:
        row = ConfigVersion(
            id=uuid4(),
            domain=ConfigDomainId.SLA,
            version=1,
            origin=ConfigVersionOrigin.BASELINE,
            commit_sha=None,
            content_sha256="b" * 64,
            compiled=json.loads(SLA.to_json()),
            compiled_sha256=compiled_sha256 or SLA.sha256(),
            schema_version=1,
            status=ConfigVersionStatus.IN_PROD,
            author_id="vibesoar",
            committed_at=datetime.now(UTC),
            synced_at=datetime.now(UTC),
        )
        s.add(row)
        s.flush()
        activation = ConfigActivation(
            id=uuid4(),
            domain=ConfigDomainId.SLA,
            version_id=row.id,
            kind=ConfigActivationKind.BASELINE,
            activated_by="vibesoar",
        )
        s.add(activation)
        s.flush()
        s.add(
            OutboxEvent(
                event_type=AUDIT_BASELINE_ACTIVATED,
                aggregate_type="config_version",
                aggregate_id=str(row.id),
                actor_id="vibesoar",
                payload={
                    "domain": "sla",
                    "version": 1,
                    "activationId": str(activation.id),
                    "compiledSha256": compiled_sha256 or SLA.sha256(),
                },
            )
        )
        s.flush()
        append_all(s, role=None)
        s.commit()
    return row


async def test_without_an_sla_activation_the_snapshot_is_rbacs_own(world: World) -> None:
    loader = make_loader(world)
    await loader.start()
    assert loader.snapshot() is CODE
    assert [o.domain for o in loader.others] == [
        ConfigDomainId.SLA,
        ConfigDomainId.COMPLIANCE,
        ConfigDomainId.CONNECTORS,
        ConfigDomainId.DETECTION,
        ConfigDomainId.RESPONSE,
        ConfigDomainId.PRIVACY,
        ConfigDomainId.INSIDER,
        ConfigDomainId.LINT,
    ]


async def test_the_sla_version_is_loaded_and_bound_next_to_rbac(world: World) -> None:
    world.baseline(compile_baseline())
    sla_baseline(world)
    loader = make_loader(world)
    await loader.start()
    snapshot = loader.snapshot()
    assert snapshot.available
    assert snapshot.label == "rbac:1", "policyVersion stays RBAC's"
    [other] = snapshot.others
    assert (other.domain, other.version, other.label) == (ConfigDomainId.SLA, 1, "sla:1")
    assert active_sla() is None
    with activate(snapshot):
        loaded = active_sla()
        assert loaded is not None
        assert loaded.sha256() == SLA.sha256()
    assert active_sla() is None
    with Session(world.owner) as s:
        domains = sorted(d.value for d in s.scalars(select(ConfigLoad.domain)))
    assert domains == ["rbac", "sla"]


async def test_a_tampered_sla_value_is_refused_and_nothing_decides(world: World) -> None:
    world.baseline(compile_baseline())
    row = sla_baseline(world, compiled_sha256="0" * 64)
    loader = make_loader(world)
    await loader.start()
    snapshot = loader.snapshot()
    assert not snapshot.available, "G16: an activated domain with nothing loadable"
    assert snapshot.unavailable == (ConfigDomainId.SLA,)
    assert world.status(row) is ConfigVersionStatus.DEGRADED
