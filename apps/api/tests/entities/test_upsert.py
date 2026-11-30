"""Upsert service: source attribution, identity resolution, edges, outbox events."""

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.entities import (
    EdgeObservation,
    EntityObservation,
    IdentityConflictError,
    UnknownEntityError,
    resolve_entity_id,
    upsert_edge,
    upsert_entity,
)
from vibesoar_contracts.enums import EdgeKind
from vibesoar_db.models import Edge, Entity, EntityAlias, OutboxEvent

ENTRA_OBJECT_ID = "3f2a8c1e-5b7d-4e2f-9a61-0c4d8e7b2a19"


def ad_user() -> EntityObservation:
    return EntityObservation(
        id="user:jmeier",
        display_name="Jonas Meier",
        attributes={"department": "Finance"},
        aliases=["jmeier@corp.example"],
        source="active-directory",
    )


def entra_user() -> EntityObservation:
    return EntityObservation(
        id=f"user:{ENTRA_OBJECT_ID}",
        display_name="Jonas Meier",
        attributes={"mfa": True},
        aliases=["jmeier@corp.example"],
        source="entra-id",
    )


async def count(session: AsyncSession, model: type[Entity] | type[OutboxEvent]) -> int:
    result = await session.scalar(select(func.count()).select_from(model))
    return int(result or 0)


async def test_new_entity_is_created_with_its_source(session: AsyncSession) -> None:
    result = await upsert_entity(session, ad_user())

    assert result.created
    assert result.entity_id == "user:jmeier"
    row = await session.get(Entity, "user:jmeier")
    assert row is not None
    assert row.sources == ["active-directory"]
    assert row.attributes == {"department": "Finance"}


async def test_second_source_is_attributed_and_attributes_merge(session: AsyncSession) -> None:
    await upsert_entity(session, ad_user())
    result = await upsert_entity(
        session,
        EntityObservation(
            id="user:jmeier",
            display_name="Jonas Meier",
            attributes={"riskScore": 72},
            source="ueba",
        ),
    )

    assert not result.created
    assert result.changed
    row = await session.get(Entity, "user:jmeier")
    assert row is not None
    assert row.sources == ["active-directory", "ueba"]
    assert row.attributes == {"department": "Finance", "riskScore": 72}


async def test_unchanged_observation_changes_nothing(session: AsyncSession) -> None:
    await upsert_entity(session, ad_user())
    events = await count(session, OutboxEvent)

    result = await upsert_entity(session, ad_user())

    assert not result.created
    assert not result.changed
    assert await count(session, OutboxEvent) == events


async def test_upsert_emits_one_outbox_event_without_attribute_values(
    session: AsyncSession,
) -> None:
    await upsert_entity(session, ad_user(), actor_id="system")
    await session.flush()

    events = list(await session.scalars(select(OutboxEvent)))
    assert len(events) == 1
    assert events[0].event_type == "entity.upserted"
    assert events[0].aggregate_id == "user:jmeier"
    assert events[0].payload["source"] == "active-directory"
    assert "Finance" not in str(events[0].payload)


async def test_ids_and_aliases_are_case_insensitive(session: AsyncSession) -> None:
    result = await upsert_entity(
        session,
        EntityObservation(
            id="device:LAPTOP-ZH-0412", display_name="LAPTOP-ZH-0412", source="defender-endpoint"
        ),
    )

    assert result.entity_id == "device:laptop-zh-0412"
    assert await resolve_entity_id(session, "device:Laptop-ZH-0412") == "device:laptop-zh-0412"


@pytest.mark.parametrize("entra_first", [True, False])
async def test_username_upn_and_entra_object_id_resolve_to_one_user(
    session: AsyncSession, entra_first: bool
) -> None:
    observations = [entra_user(), ad_user()] if entra_first else [ad_user(), entra_user()]
    ids = {(await upsert_entity(session, o)).entity_id for o in observations}

    assert len(ids) == 1
    (node,) = ids
    for ref in (
        "user:jmeier",
        "user:JMeier@Corp.Example",
        f"user:{ENTRA_OBJECT_ID}",
        f"user:{ENTRA_OBJECT_ID.upper()}",
    ):
        assert await resolve_entity_id(session, ref) == node
    users = await session.scalar(
        select(func.count()).select_from(Entity).where(Entity.kind == "user")
    )
    assert users == 1
    row = await session.get(Entity, node)
    assert row is not None
    assert sorted(row.sources) == ["active-directory", "entra-id"]
    assert row.attributes == {"department": "Finance", "mfa": True}


async def test_aliases_are_scoped_to_their_kind(session: AsyncSession) -> None:
    await upsert_entity(session, ad_user())
    result = await upsert_entity(
        session,
        EntityObservation(id="device:jmeier", display_name="jmeier", source="defender-endpoint"),
    )

    assert result.created
    assert result.entity_id == "device:jmeier"


async def test_aliases_of_two_different_entities_are_a_conflict(session: AsyncSession) -> None:
    await upsert_entity(session, ad_user())
    await upsert_entity(
        session,
        EntityObservation(
            id="user:aschmid",
            display_name="Anna Schmid",
            aliases=["aschmid@corp.example"],
            source="active-directory",
        ),
    )
    entities_before = await count(session, Entity)

    with pytest.raises(IdentityConflictError) as error:
        await upsert_entity(
            session,
            EntityObservation(
                id=f"user:{ENTRA_OBJECT_ID}",
                display_name="Mixed up",
                aliases=["jmeier@corp.example", "aschmid@corp.example"],
                source="entra-id",
            ),
        )

    assert error.value.entity_ids == ["user:aschmid", "user:jmeier"]
    assert await count(session, Entity) == entities_before
    stray = await session.scalar(
        select(EntityAlias).where(EntityAlias.alias == f"user:{ENTRA_OBJECT_ID}")
    )
    assert stray is None


async def test_classification_is_never_lowered_by_a_source(session: AsyncSession) -> None:
    await upsert_entity(
        session,
        EntityObservation(
            id="share:payroll",
            display_name="Payroll",
            attributes={"classification": "confidential"},
            source="active-directory",
        ),
    )
    await upsert_entity(
        session,
        EntityObservation(
            id="share:payroll",
            display_name="Payroll",
            attributes={"classification": "internal", "path": "\\\\srv-finance\\payroll"},
            source="varonis",
        ),
    )

    row = await session.get(Entity, "share:payroll")
    assert row is not None
    assert row.attributes["classification"] == "confidential"
    assert row.attributes["path"] == "\\\\srv-finance\\payroll"


@pytest.mark.parametrize(
    "payload",
    [
        {"id": "spaceship:x1", "displayName": "X1", "source": "fortigate"},
        {"id": "user:jmeier", "displayName": "J", "source": "Not A Slug"},
        {"id": "user:jmeier", "displayName": "", "source": "fortigate"},
        {"id": "user:j meier", "displayName": "J", "source": "fortigate"},
        {"id": "nokind", "displayName": "J", "source": "fortigate"},
        {
            "id": "user:jmeier",
            "displayName": "J",
            "source": "fortigate",
            "attributes": {"classification": "public"},
        },
        {"id": "user:jmeier", "displayName": "J", "source": "fortigate", "aliases": ["a b"]},
        {"id": "user:jmeier", "displayName": "J", "source": "fortigate", "unexpected": 1},
    ],
)
def test_invalid_observations_are_rejected(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        EntityObservation.model_validate(payload)


async def test_edge_resolves_aliases_and_attributes_sources(session: AsyncSession) -> None:
    await upsert_entity(session, entra_user())
    await upsert_entity(
        session,
        EntityObservation(
            id="device:laptop-zh-0412", display_name="LAPTOP-ZH-0412", source="defender-endpoint"
        ),
    )

    first = await upsert_edge(
        session,
        EdgeObservation.model_validate(
            {
                "from": "user:jmeier@corp.example",
                "to": "device:LAPTOP-ZH-0412",
                "kind": "logged_on_to",
                "source": "defender-endpoint",
            }
        ),
    )
    again = await upsert_edge(
        session,
        EdgeObservation(
            from_=f"user:{ENTRA_OBJECT_ID}",
            to="device:laptop-zh-0412",
            kind=EdgeKind.LOGGED_ON_TO,
            source="entra-id",
        ),
    )
    same = await upsert_edge(
        session,
        EdgeObservation(
            from_=f"user:{ENTRA_OBJECT_ID}",
            to="device:laptop-zh-0412",
            kind=EdgeKind.LOGGED_ON_TO,
            source="entra-id",
        ),
    )

    assert first.created
    assert first.from_id == f"user:{ENTRA_OBJECT_ID}"
    assert not again.created
    assert again.changed
    assert not same.changed
    rows = list(await session.scalars(select(Edge)))
    assert len(rows) == 1
    assert rows[0].sources == ["defender-endpoint", "entra-id"]
    edge_events = await session.scalars(
        select(OutboxEvent).where(OutboxEvent.event_type == "entity.edge_upserted")
    )
    assert len(list(edge_events)) == 2


async def test_edge_to_unknown_entity_is_refused(session: AsyncSession) -> None:
    await upsert_entity(session, ad_user())

    with pytest.raises(UnknownEntityError):
        await upsert_edge(
            session,
            EdgeObservation(
                from_="user:jmeier",
                to="device:missing",
                kind=EdgeKind.LOGGED_ON_TO,
                source="defender-endpoint",
            ),
        )
    with pytest.raises(UnknownEntityError):
        await upsert_edge(
            session,
            EdgeObservation(
                from_="user:missing",
                to="user:jmeier",
                kind=EdgeKind.OWNS,
                source="defender-endpoint",
            ),
        )


async def test_edge_from_an_entity_to_itself_is_refused(session: AsyncSession) -> None:
    await upsert_entity(session, entra_user())

    with pytest.raises(ValueError, match="two different entities"):
        await upsert_edge(
            session,
            EdgeObservation(
                from_="user:jmeier@corp.example",
                to=f"user:{ENTRA_OBJECT_ID}",
                kind=EdgeKind.OWNS,
                source="entra-id",
            ),
        )


def test_edge_with_unknown_kind_is_rejected() -> None:
    with pytest.raises(ValidationError):
        EdgeObservation.model_validate(
            {"from": "user:a", "to": "user:b", "kind": "likes", "source": "entra-id"}
        )
