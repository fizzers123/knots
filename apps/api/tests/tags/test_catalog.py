"""The tag catalog: ``listTags``, ``createTag``, ``updateTag`` (LV-014)."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import DDOS, RETIRED, THIRD_PARTY, Caller, outbox_count, outbox_since


async def test_everyone_with_tag_read_lists_system_tags_first_then_active_team_tags(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("rkeller", "avogel", "aweber", "pfrei"):
        caller.use(name)
        response = await client.get("/tags")
        assert response.status_code == 200, name
        ids = [t["id"] for t in response.json()]
        assert ids == ["migrated-history", "testing", DDOS, THIRD_PARTY], name
    body = {t["id"]: t for t in response.json()}
    assert body["testing"]["kind"] == "system"
    assert body["testing"]["createdBy"] is None
    assert body[THIRD_PARTY] | {"createdAt": None, "updatedAt": None} == {
        "id": THIRD_PARTY,
        "label": "Third party",
        "description": "",
        "kind": "team",
        "color": "warning",
        "active": True,
        "createdBy": "pfrei",
        "createdAt": None,
        "updatedBy": None,
        "updatedAt": None,
    }


async def test_inactive_tags_and_kind_filter(client: httpx.AsyncClient) -> None:
    response = await client.get("/tags", params={"includeInactive": "true", "kind": "team"})
    assert [t["id"] for t in response.json()] == [DDOS, RETIRED, THIRD_PARTY]
    response = await client.get("/tags", params={"kind": "system"})
    assert [t["id"] for t in response.json()] == ["migrated-history", "testing"]


@pytest.mark.parametrize("name", ["jmeier", "tadmin"])
async def test_roles_without_tag_read_get_403(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    response = await client.get("/tags")
    assert response.status_code == 403
    assert response.json()["details"] == {"reason": "no_rule"}


async def test_soc_lead_creates_a_team_tag_with_one_event(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """CF-021: every request names its RBAC version, here ``code``."""
    caller.use("pfrei")
    before = await outbox_count(session)
    response = await client.post(
        "/tags",
        json={"id": "regulator-visible", "label": "Regulator visible", "color": "danger"},
    )
    assert response.status_code == 201, response.text
    tag = response.json()
    assert (tag["kind"], tag["active"], tag["createdBy"], tag["color"]) == (
        "team",
        True,
        "pfrei",
        "danger",
    )
    emitted = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_type, e.aggregate_id) for e in emitted] == [
        ("tag.created", "tag", "regulator-visible")
    ]
    assert emitted[0].payload == {
        "tagId": "regulator-visible",
        "kind": "team",
        "active": True,
        "policyVersion": "code",
    }

    again = await client.post("/tags", json={"id": "regulator-visible", "label": "Again"})
    assert again.status_code == 409
    assert await outbox_count(session) == before + 1


@pytest.mark.parametrize("name", ["rkeller", "aweber", "tadmin", "jmeier"])
async def test_only_soc_lead_manages_the_catalog(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    caller.use(name)
    before = await outbox_count(session)
    created = await client.post("/tags", json={"id": "lessons-learned", "label": "Lessons"})
    updated = await client.patch(f"/tags/{THIRD_PARTY}", json={"label": "3rd party"})
    assert (created.status_code, updated.status_code) == (403, 403)
    assert await outbox_count(session) == before


@pytest.mark.parametrize("tag_id", ["testing", "migrated-history"])
async def test_system_tag_ids_are_reserved_and_never_change(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, tag_id: str
) -> None:
    caller.use("pfrei")
    before = await outbox_count(session)
    created = await client.post("/tags", json={"id": tag_id, "label": "Mine now"})
    assert created.status_code == 422
    updated = await client.patch(f"/tags/{tag_id}", json={"label": "Mine now"})
    assert updated.status_code == 403
    assert updated.json()["code"] == "system_tag"
    assert await outbox_count(session) == before


async def test_soc_lead_updates_and_deactivates_a_team_tag(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """An update that changes nothing emits no event."""
    caller.use("pfrei")
    before = await outbox_count(session)
    response = await client.patch(
        f"/tags/{THIRD_PARTY}", json={"label": "Third party (DORA)", "active": False}
    )
    assert response.status_code == 200, response.text
    tag = response.json()
    assert (tag["label"], tag["active"], tag["updatedBy"]) == ("Third party (DORA)", False, "pfrei")
    emitted = await outbox_since(session, before)
    assert [(e.event_type, e.payload) for e in emitted] == [
        (
            "tag.updated",
            {
                "tagId": THIRD_PARTY,
                "fields": ["label", "active"],
                "active": False,
                "policyVersion": "code",
            },
        )
    ]
    same = await client.patch(f"/tags/{THIRD_PARTY}", json={"active": False})
    assert same.status_code == 200
    assert await outbox_count(session) == before + 1
    listed = await client.get("/tags")
    assert THIRD_PARTY not in {t["id"] for t in listed.json()}


async def test_unknown_tag_and_empty_update(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("pfrei")
    assert (await client.patch("/tags/no-such-tag", json={"label": "X"})).status_code == 404
    assert (await client.patch(f"/tags/{DDOS}", json={})).status_code == 422
    caller.use("jmeier")
    assert (await client.patch("/tags/no-such-tag", json={"label": "X"})).status_code == 403
