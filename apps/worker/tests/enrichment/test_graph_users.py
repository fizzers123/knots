"""FT-091: the users the directory sections found are nodes of the entity graph.

SEC-INC-48198 is a seeded history story: KNOTS never ingested its DLP and Sentinel alerts,
so detection, the only writer of ``user:`` nodes from alerts, never created its departing
relationship manager ``u10227``. Its enrichment (the job names the story's entities) found
the user in Active Directory and Entra ID, but the graph did not know them: the entity page
was empty, and KNOTS Simple UEBA skipped the user as ``not_in_graph``, so the risk page of
the demo's highest score answered 404 "User not found" (``e2e/tests/20-ueba-risk.spec.ts``).
"""

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind, EntityKind
from vibesoar_db.models import Entity, EntityAlias, OutboxEvent
from vibesoar_worker.enrichment import EnrichmentService
from vibesoar_worker.enrichment.graph import UserSeen, directory_users
from vibesoar_worker.ueba.store import resolve_user

from .conftest import MakeTicket, World

K = ContextSectionKind
DLP_TICKET = "SEC-INC-48198"
LOGIN = "u10227"
USER = f"user:{LOGIN}"
NAME = "Demo Employee C (u10227)"
STRANGER = "user:nobody-here"


def test_the_users_an_access_section_found_and_nothing_else() -> None:
    data: dict[str, JsonValue] = {
        "users": [
            {"userId": USER, "account": {"displayName": NAME}, "groups": []},
            {"userId": "user:rkeller", "account": {}},
            {"userId": USER, "account": {"displayName": "a second entry"}},
            {"userId": "user:Not Canonical"},
            {"userId": "device:laptop-zh-0322"},
            {"account": {"displayName": "no id"}},
            "not an object",
        ],
        "notFound": ["user:nobody-here"],
    }

    assert directory_users(K.ACCESS, "active-directory", data) == [
        UserSeen(USER, NAME, "active-directory"),
        UserSeen("user:rkeller", "rkeller", "active-directory"),
    ]


def test_an_access_account_brings_its_company_and_entra_id_none() -> None:
    """AN-026 (ADR 0029 IRG8): the Active Directory account's ``company`` is the user's
    legal entity for an insider case; only the ``access`` section's account carries it."""
    data: dict[str, JsonValue] = {
        "users": [
            {
                "userId": USER,
                "account": {"displayName": NAME, "company": " Example Privatbank AG "},
            },
            {"userId": "user:rkeller", "account": {"displayName": "R. Keller", "company": ""}},
        ],
    }
    assert directory_users(K.ACCESS, "active-directory", data) == [
        UserSeen(USER, NAME, "active-directory", "Example Privatbank AG"),
        UserSeen("user:rkeller", "R. Keller", "active-directory"),
    ]
    entra: dict[str, JsonValue] = {
        "users": [
            {"userId": USER, "user": {"displayName": NAME, "company": "Example Privatbank AG"}}
        ]
    }
    assert directory_users(K.IDENTITY_RISK, "entra-id", entra) == [UserSeen(USER, NAME, "entra-id")]


def test_identity_risk_names_the_user_from_entra_id_and_other_sections_none() -> None:
    data: dict[str, JsonValue] = {
        "users": [{"userId": USER, "user": {"displayName": NAME}, "riskLevel": "none"}],
        "notFound": [],
    }

    assert directory_users(K.IDENTITY_RISK, "entra-id", data) == [UserSeen(USER, NAME, "entra-id")]
    assert directory_users(K.ENDPOINT, "defender-endpoint", data) == []


def _plant_person(world: World) -> None:
    """The story's person in the directory and in Entra ID, as its world plants them."""
    world.suite.active_directory.add_user(LOGIN, NAME, "Client Advisory ZH", "Relationship Manager")
    world.suite.entra_id.add_user(LOGIN, NAME, "Client Advisory ZH", "Relationship Manager")


async def _forget(sessions: async_sessionmaker[AsyncSession], *entity_ids: str) -> None:
    async with sessions() as session, session.begin():
        await session.execute(
            delete(OutboxEvent).where(
                OutboxEvent.aggregate_type == "entity", OutboxEvent.aggregate_id.in_(entity_ids)
            )
        )
        await session.execute(delete(EntityAlias).where(EntityAlias.entity_id.in_(entity_ids)))
        await session.execute(delete(Entity).where(Entity.id.in_(entity_ids)))


async def _entity(sessions: async_sessionmaker[AsyncSession], entity_id: str) -> Entity | None:
    async with sessions() as session:
        return await session.scalar(select(Entity).where(Entity.id == entity_id))


async def _events(sessions: async_sessionmaker[AsyncSession], entity_id: str) -> list[OutboxEvent]:
    async with sessions() as session:
        return list(
            await session.scalars(
                select(OutboxEvent)
                .where(
                    OutboxEvent.aggregate_type == "entity", OutboxEvent.aggregate_id == entity_id
                )
                .order_by(OutboxEvent.id)
            )
        )


async def history_ticket(make_ticket: MakeTicket) -> str:
    """SEC-INC-48198 as seeded: no alert, no ``entityRef`` on its activity."""
    return await make_ticket(
        DLP_TICKET,
        title="DLP and UEBA: departing relationship manager exported a client list",
        classification="cid",
        state="in_progress",
    )


async def test_a_user_the_directory_found_becomes_a_node_that_ueba_resolves(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """The node carries the directory's company (the legal entity an insider case checks,
    AN-026, ADR 0029 IRG8) and still no ticket data. Its events follow the sections in
    display order: identity_risk (Entra ID) before access (the directory)."""
    _plant_person(world)
    await _forget(sessions, USER, STRANGER)
    ticket = await history_ticket(make_ticket)
    async with sessions() as session:
        assert await resolve_user(session, LOGIN) is None, "UEBA: not_in_graph"

    report = await service.enrich(ticket, entity_ids=[USER, STRANGER])

    assert report is not None
    for kind in (K.ACCESS, K.IDENTITY_RISK):
        assert report.sections[kind].data["notFound"] == [STRANGER]
    assert USER in report.entities_resolved
    assert STRANGER not in report.entities_resolved, "a user no directory knows is no node"
    assert await _entity(sessions, STRANGER) is None
    user = await _entity(sessions, USER)
    assert user is not None
    assert user.kind is EntityKind.USER
    assert user.display_name == NAME
    assert user.attributes == {"classification": "internal", "company": "Example Privatbank AG"}
    assert sorted(user.sources) == ["active-directory", "entra-id"]
    async with sessions() as session:
        assert await resolve_user(session, LOGIN) == USER, "UEBA scores the user now"
        aliases = list(
            await session.scalars(select(EntityAlias.alias).where(EntityAlias.entity_id == USER))
        )
    assert aliases == [USER]
    events = await _events(sessions, USER)
    assert all(e.event_type == "entity.upserted" for e in events)
    assert [e.payload for e in events] == [
        {"source": "entra-id", "created": True, "aliasesAdded": 1},
        {"source": "active-directory", "created": False, "aliasesAdded": 0},
    ], "one event per change, never a value"
    assert NAME not in str([e.payload for e in events])

    again = await service.enrich(ticket, entity_ids=[USER])
    assert again is not None
    assert USER not in again.entities_resolved
    assert len(await _events(sessions, USER)) == len(events), "a second run changes nothing"


async def test_a_known_user_keeps_its_node_and_gains_the_source_only(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """The node gains nothing but the source and the directory's company it lacked (AN-026,
    ADR 0029 IRG8)."""
    _plant_person(world)
    await _forget(sessions, USER)
    async with sessions() as session, session.begin():
        session.add(
            Entity(
                id=USER,
                kind=EntityKind.USER,
                display_name=LOGIN,
                attributes={},
                sources=["dlp-gateway"],
            )
        )
    ticket = await history_ticket(make_ticket)

    report = await service.enrich(ticket, entity_ids=[USER])

    assert report is not None
    assert USER not in report.entities_resolved
    user = await _entity(sessions, USER)
    assert user is not None
    assert user.display_name == LOGIN, "detection's node is not renamed"
    assert user.attributes == {"company": "Example Privatbank AG"}
    assert sorted(user.sources) == ["active-directory", "dlp-gateway", "entra-id"]
