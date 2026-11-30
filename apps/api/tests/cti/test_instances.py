"""AN-036: ``getCtiInstances`` for the connector page of ``taxii-cti``.

Read only, from the ``connectors`` version in force; ``connector.read`` exactly as the
connector read routes (platform admins, SOC leads, auditors), deny by default for every
other role; never a secret reference, an endpoint URL or a tenant in the answer.

AN-050: each read collection's ``lastRun`` is its row in ``cti_reads`` (the worker's
``cti.ingested``), a failed read's too with its code; a publish-only collection and another
instance's rows are never shown; the table is read in a rolled back system-scope savepoint.
"""

import json
from datetime import UTC, datetime
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import store
from vibesoar_api.cti import instances
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.cti import CtiDirection, CtiInstanceStatus
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db import models as db
from vibesoar_db.rls import system_writes
from vibesoar_policy.config.connectors.compiled import CompiledConnectors

from .conftest import INSTANCE, PUBLISH, READ, Caller, compiled

URL = "/cti/instances"
READERS = {Role.PLATFORM_ADMIN, Role.SOC_LEAD, Role.AUDITOR}


class Connectors:
    """The ``connectors`` version ``instances`` sees; tests replace it."""

    def __init__(self) -> None:
        self.value: CompiledConnectors | None = compiled(advisoryCollections=READ)
        self.stopped = False


@pytest.fixture
def connectors(monkeypatch: pytest.MonkeyPatch) -> Connectors:
    found = Connectors()

    async def open_stop(session: AsyncSession, connector_id: str) -> db.ConnectorActivation | None:
        del session
        if found.stopped and connector_id == "taxii-cti":
            return db.ConnectorActivation(connector_id=connector_id)
        return None

    monkeypatch.setattr(instances, "active_connectors", lambda: found.value)
    monkeypatch.setattr(store, "open_stop", open_stop)
    return found


def _as(caller: Caller, role: Role) -> None:
    caller.principal = Principal(
        user_id=f"u-{role.value.replace('_', '-')}",
        display_name="Test",
        roles=frozenset({role}),
        group_ids=frozenset({"soc-l2"}),
        max_classification=Classification.CID,
    )


@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
async def test_only_connector_readers_read_the_instances(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors, role: Role
) -> None:
    del connectors
    _as(caller, role)
    response = await client.get(URL)
    if role in READERS:
        assert response.status_code == 200
        assert [CtiInstanceStatus.model_validate(i).instance_id for i in response.json()] == [
            INSTANCE
        ]
    else:
        assert response.status_code == 403
        assert response.json()["code"] == "forbidden"


async def test_collections_with_direction_and_no_counts_yet(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors
) -> None:
    del connectors
    _as(caller, Role.SOC_LEAD)
    [found] = (await client.get(URL)).json()
    assert found == {
        "instanceId": INSTANCE,
        "connectorId": "taxii-cti",
        "enabled": True,
        "stopped": False,
        "publishWriter": True,
        "collections": [
            {"collectionId": READ, "directions": ["read"], "advisories": True, "lastRun": None},
            {
                "collectionId": PUBLISH,
                "directions": ["publish"],
                "advisories": False,
                "lastRun": None,
            },
        ],
    }


async def test_no_secret_reference_endpoint_or_tenant_in_the_answer(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors
) -> None:
    del connectors
    _as(caller, Role.PLATFORM_ADMIN)
    text = json.dumps((await client.get(URL)).json())
    for value in ("api-token", "taxii-cti/", "mock-world", "prod", "/taxii/", "identity--"):
        assert value not in text


async def test_a_stopped_instance_and_a_switched_off_writer(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors
) -> None:
    connectors.value = compiled(enabled=False)
    connectors.stopped = True
    _as(caller, Role.AUDITOR)
    [found] = (await client.get(URL)).json()
    assert (found["enabled"], found["stopped"], found["publishWriter"]) == (False, True, False)


async def test_no_version_or_no_instance_is_an_empty_list(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors
) -> None:
    _as(caller, Role.SOC_LEAD)
    connectors.value = None
    assert (await client.get(URL)).json() == []
    connectors.value = CompiledConnectors(instances={}, providers={})
    assert (await client.get(URL)).json() == []


def test_collections_of_reads_the_attributes_in_one_place() -> None:
    found = instances.collections_of(
        {
            "readCollections": f"{READ}, shared ,{READ},bad id",
            "publishCollections": f"shared,{PUBLISH}",
            "advisoryCollections": f"{READ},{PUBLISH}",
        }
    )
    assert [(c.collection_id, c.directions, c.advisories) for c in found] == [
        (READ, [CtiDirection.READ], True),
        ("shared", [CtiDirection.READ, CtiDirection.PUBLISH], False),
        (PUBLISH, [CtiDirection.PUBLISH], False),
    ]
    assert instances.collections_of({}) == []


async def _read(
    session: AsyncSession,
    collection: str,
    *,
    instance: str = INSTANCE,
    failed: str | None = None,
    read: int = 14,
) -> None:
    async with system_writes(session):
        session.add(
            db.CtiRead(
                instance_id=instance,
                collection_id=collection,
                read_id=uuid4(),
                finished_at=datetime(2026, 11, 21, 7, 5, tzinfo=UTC),
                read=read,
                accepted=9,
                context=2,
                refused={"tlp_red_refused": 1, "not_read": 2},
                failed=failed,
            )
        )
        await session.flush()


async def test_a_read_collection_shows_its_last_read(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors, session: AsyncSession
) -> None:
    """A publish-only collection never shows a read, nor does another instance's read."""
    del connectors
    await _read(session, READ)
    await _read(session, PUBLISH)
    await _read(session, READ, instance="cti-other")
    _as(caller, Role.AUDITOR)
    [found] = (await client.get(URL)).json()
    by_id = {c["collectionId"]: c["lastRun"] for c in found["collections"]}
    assert by_id == {
        READ: {
            "finishedAt": "2026-11-21T07:05:00Z",
            "read": 14,
            "accepted": 9,
            "context": 2,
            "refused": {"not_read": 2, "tlp_red_refused": 1},
            "failed": None,
        },
        PUBLISH: None,
    }


async def test_a_read_that_failed_part_way_shows_its_code_and_its_counts_so_far(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors, session: AsyncSession
) -> None:
    del connectors
    await _read(session, READ, failed="silver_timed_out", read=20)
    _as(caller, Role.SOC_LEAD)
    [found] = (await client.get(URL)).json()
    [last] = [c["lastRun"] for c in found["collections"] if c["collectionId"] == READ]
    assert (last["read"], last["accepted"], last["context"], last["failed"]) == (
        20,
        9,
        2,
        "silver_timed_out",
    )


async def test_the_reads_are_read_in_system_scope_and_the_scope_ends_with_them(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors, session: AsyncSession
) -> None:
    del connectors
    await _read(session, READ)
    assert (await session.execute(text("SELECT count(*) FROM cti_reads"))).scalar_one() == 0
    _as(caller, Role.PLATFORM_ADMIN)
    assert (await client.get(URL)).status_code == 200
    scope = await session.execute(text("SELECT current_setting('vibesoar.system_scope', true)"))
    assert scope.scalar_one() in (None, "")
    assert (await session.execute(text("SELECT count(*) FROM cti_reads"))).scalar_one() == 0


async def test_a_reader_without_connector_read_never_reaches_the_reads(
    client: httpx.AsyncClient, caller: Caller, connectors: Connectors, session: AsyncSession
) -> None:
    del connectors
    await _read(session, READ)
    _as(caller, Role.ANALYST_L2)
    response = await client.get(URL)
    assert response.status_code == 403
    assert "tlp_red_refused" not in response.text
