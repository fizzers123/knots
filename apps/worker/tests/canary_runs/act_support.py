"""Helpers of the Act notebook canary tests (NB-037c): the shipped Act notebooks compiled
as the sync compiles them, NB-051's isolate v2, CN-024's PROD in process and a PROD notebook
runtime on it. Only names that exist without NB-037c, so a test of the gap can import them.
Synthetic data only."""

import json
import platform
import shutil
import sys
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import httpx
import pytest
from knots.notebook import sha256 as notebook_sha256
from knots.sandbox import MIN_RUN_LANDLOCK_ABI, landlock_abi
from sqlalchemy import select

from vibesoar_connector_sdk.broker import EgressPolicy, RequestBroker
from vibesoar_connector_sdk.broker.seal import SealSink
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF, PROD_TENANT, PROFILES, token_ref
from vibesoar_connectors_mock.scenario import build_demo_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.connector_content import ConnectorVersionOrigin, ConnectorVersionStatus
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_ROLLED_BACK,
    NotebookKind,
)
from vibesoar_db import models as db
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World as MockWorld
from vibesoar_mockworld.world import Worlds
from vibesoar_worker.connectors.instances import resolve_instance
from vibesoar_worker.connectors.loader import WORLD_USER_AGENT, ConnectorLoader, ConnectorSource
from vibesoar_worker.connectors.notebooks import LoadedAct, NotebookRuntime
from vibesoar_worker.connectors.replay import MemorySecrets
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.notebooks.folder import SOURCE_NAMESPACES

from .conftest import Sessions
from .test_connector_canaries import WORLD_URL, Prod, Recording

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
CHANGES: Final = ROOT / "scripts" / "demo_capabilities" / "detection"
STEM: Final = "act-defender-endpoint-endpoint-isolate"
ISOLATE: Final = f"detection/{STEM}"
ISOLATE_STORAGE: Final = f"detection--{STEM}"
NO_CANARY: Final = frozenset({"firewall.update_policy", "sandbox.submit_file"})
"""CN-024's kinds without a canary entity: a rule of the demo firewall, a file hash."""
JUSTIFICATION: Final = "Look the machine up by its name first (NB-037c canary test)."
DEMO_VALUES: Final = ("jmeier", "laptop-zh", "203.0.113.47", "SEC-INC-48213")
CANARY_VALUES: Final = ("canary-ws", "198.51.100.250", "KNOTS canary")

needs_sandbox = pytest.mark.skipif(
    not (
        sys.platform == "linux"
        and platform.machine() in ("x86_64", "AMD64")
        and landlock_abi() >= MIN_RUN_LANDLOCK_ABI
    ),
    reason="the script sandbox needs Linux x86-64 with Landlock ABI 6",
)


@dataclass(frozen=True)
class Act:
    """One Act notebook as the sync compiles it: its stored value and its file."""

    capability: str
    stem: str
    source_id: str
    action_id: str
    compiled: CompiledDefinition = field(repr=False)
    canonical: bytes = field(repr=False)
    sha256: str
    data: bytes = field(repr=False)

    @property
    def notebook_id(self) -> str:
        return f"{self.capability}/{self.stem}"

    @property
    def storage(self) -> str:
        return f"{self.capability}--{self.stem}"

    def loaded(self, version: int) -> LoadedAct:
        return LoadedAct(
            notebook_id=self.notebook_id,
            source_id=self.source_id,
            action_id=self.action_id,
            version=version,
            compiled=self.compiled,
            notebook=self.data,
            compiled_sha256=self.sha256,
            content_sha256=notebook_sha256(self.data),
        )


def compile_acts(folder: Path) -> dict[str, Act]:
    """The Act notebooks of a capability folder, by stem."""
    compilation = read_capability_directory(folder).compile(namespaces=SOURCE_NAMESPACES)
    compilation.raise_if_refused()
    found: dict[str, Act] = {}
    for stem, notebook in sorted(compilation.notebooks.items()):
        if notebook.kind is not NotebookKind.ACT:
            continue
        meta = notebook.notebook.meta
        assert meta.source is not None
        assert meta.action is not None
        assert notebook.compiled is not None
        assert notebook.compilation is not None
        found[stem] = Act(
            compilation.capability.value,
            stem,
            meta.source,
            meta.action,
            notebook.compiled,
            notebook.compilation.canonical_json,
            notebook.compilation.sha256,
            (folder / file_of(stem)).read_bytes(),
        )
    return found


def shipped_acts() -> list[Act]:
    """The 23 Act notebooks of ``capabilities/`` (NB-050), version 1 of each."""
    found: list[Act] = []
    for capability in Capability:
        folder = CAPABILITIES / capability.value
        if (folder / "capability.yaml").is_file():
            found += compile_acts(folder).values()
    return found


SHIPPED: Final = shipped_acts()
SHIPPED_ISOLATE: Final = next(a for a in SHIPPED if a.stem == STEM)


def isolate_v2(tmp_path: Path) -> Act:
    """NB-051's version 2 of the isolate notebook (look the machine up by its name, then
    isolate it): a script form, compiled with Detection's shipped manifest."""
    folder = tmp_path / "v2" / "detection"
    (folder / "tests").mkdir(parents=True)
    shutil.copy(CAPABILITIES / "detection" / "capability.yaml", folder)
    (folder / file_of(STEM)).parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(CHANGES / file_of(STEM), folder / file_of(STEM))
    shutil.copy(
        CHANGES / "tests" / "test_act_defender_endpoint_endpoint_isolate.py", folder / "tests"
    )
    return compile_acts(folder)[STEM]


def build_prod() -> Prod:
    """CN-024's PROD in process: the mock world's PROD tenant with the demo suite."""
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


def prod_loader(prod: Prod) -> ConnectorLoader:
    """PROD's loader under ``notebooks``: its ``notebook_broker`` is the broker factory of
    the worker's notebook runtime (the instance of the resolver, K9)."""
    return ConnectorLoader(
        prod.secrets,
        source=ConnectorSource.NOTEBOOKS,
        base_url=WORLD_URL,
        egress=EgressPolicy(["mock-world"]),
        policy=HttpPolicy(max_retries=0),
        transport=prod.transport,
    )


def never_sinks() -> SealSink:
    msg = "an action run seals nothing in Bronze (ND9)"
    raise AssertionError(msg)


async def never_hosts(_runtime: NotebookRuntime) -> KernelHost:
    msg = "an action canary needs no kernel host"
    raise AssertionError(msg)


def loaded_runtime(prod: Prod, acts: list[Act], *, unproven: bool = False) -> NotebookRuntime:
    """A PROD notebook runtime with ``acts`` loaded as version 1 (the shipped files), its
    brokers PROD's; ``unproven``: brokers without the purity proof of the native dry runs
    (CG7), as a version promoted without its ``read_purity`` run."""
    loader = prod_loader(prod)

    def unproven_broker(compiled: CompiledDefinition) -> RequestBroker:
        http = HttpTransport(
            WORLD_URL,
            prod.secrets,
            service="mock-world",
            policy=HttpPolicy(max_retries=0),
            transport=prod.transport,
            user_agent=WORLD_USER_AGENT,
            egress=EgressPolicy(["mock-world"]),
        )
        return RequestBroker(
            resolve_instance(compiled.id, base_url=WORLD_URL),
            compiled,
            prod.secrets,
            http,
            proven=frozenset(),
        )

    runtime = NotebookRuntime(
        mode="prod",
        brokers=unproven_broker if unproven else loader.notebook_broker,
        sink=never_sinks,
        host=never_hosts,
        notebooks_dir=CAPABILITIES,
    )
    for act in acts:
        runtime.acts[(act.source_id, act.action_id)] = act.loaded(1)
    return runtime


def version_row(act: Act, version: int = 1) -> db.ConnectorVersion:
    now = datetime.now(UTC)
    return db.ConnectorVersion(
        id=uuid.uuid4(),
        connector_id=act.storage,
        version=version,
        origin=ConnectorVersionOrigin.BASELINE,
        content_sha256=notebook_sha256(act.data),
        compiled=json.loads(act.canonical),
        compiled_sha256=act.sha256,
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
        justification=JUSTIFICATION,
    )


def switch_event(
    event_type: str, act: Act, version: int = 1, activation: str | None = None
) -> db.OutboxEvent:
    key = "toVersion" if event_type == AUDIT_NOTEBOOK_ROLLED_BACK else "version"
    return db.OutboxEvent(
        event_type=event_type,
        aggregate_type="notebook_version",
        aggregate_id=f"{act.notebook_id}:{version}",
        actor_id=None if event_type == AUDIT_NOTEBOOK_BASELINE_ACTIVATED else "admin2",
        payload={
            "notebookId": act.notebook_id,
            "kind": "act",
            key: version,
            "compiledSha256": act.sha256,
            "activationId": activation or str(uuid.uuid4()),
        },
    )


async def add_acts(owner: Sessions, acts: list[Act], event_type: str) -> None:
    async with owner() as session, session.begin():
        for act in acts:
            session.add(version_row(act))
            session.add(switch_event(event_type, act))


async def events(owner: Sessions, event_type: str) -> list[db.OutboxEvent]:
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.event_type == event_type)
                .order_by(db.OutboxEvent.id)
            )
        )


async def status_of(owner: Sessions, storage: str, version: int = 1) -> ConnectorVersionStatus:
    async with owner() as session:
        found = await session.scalar(
            select(db.ConnectorVersion.status).where(
                db.ConnectorVersion.connector_id == storage,
                db.ConnectorVersion.version == version,
            )
        )
    assert found is not None
    return found


def actions_posted(prod: Prod) -> list[tuple[str, object]]:
    return [(p, d) for m, p, d in prod.transport.requests if m != "GET"]
